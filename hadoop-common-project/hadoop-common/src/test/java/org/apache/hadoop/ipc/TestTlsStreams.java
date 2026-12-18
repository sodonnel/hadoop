/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.hadoop.ipc;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.DataInputStream;
import java.io.File;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.zip.CRC32;

import javax.net.ssl.SSLEngine;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.FileUtil;
import org.apache.hadoop.security.ssl.KeyStoreTestUtil;
import org.apache.hadoop.security.ssl.SSLFactory;
import org.apache.hadoop.test.GenericTestUtils;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Tests {@link TlsStreams} with itself on both ends of a loopback socket,
 * with TLS 1.3 KeyUpdate forced every 16 KB. PROTOTYPE (HADOOP-15977).
 * <p>
 * The JDK reads jdk.tls.keyLimits once, when its TLS classes load, so it
 * is set in a static initializer. Surefire runs each test class in its own
 * JVM (reuseForks=false), so it does not leak into other tests.
 */
public class TestTlsStreams {
  static {
    Security.setProperty("jdk.tls.keyLimits",
        "AES/GCM/NoPadding KeyUpdate 16384, "
            + "ChaCha20-Poly1305 KeyUpdate 16384");
  }

  private static final String BASEDIR =
      GenericTestUtils.getTempPath(TestTlsStreams.class.getSimpleName());
  private static String keystoresDir;
  private static String sslConfDir;
  private static SSLFactory serverFactory;
  private static SSLFactory clientFactory;

  private final List<AutoCloseable> toClose = new ArrayList<>();

  @BeforeAll
  public static void setup() throws Exception {
    File base = new File(BASEDIR);
    FileUtil.fullyDelete(base);
    base.mkdirs();
    keystoresDir = base.getAbsolutePath();
    sslConfDir = KeyStoreTestUtil.getClasspathDir(TestTlsStreams.class);
    Configuration conf = new Configuration(false);
    KeyStoreTestUtil.setupSSLConfig(keystoresDir, sslConfDir, conf, false);
    conf.set(SSLFactory.SSL_ENABLED_PROTOCOLS_KEY, "TLSv1.3");
    serverFactory = new SSLFactory(SSLFactory.Mode.SERVER, conf);
    serverFactory.init();
    clientFactory = new SSLFactory(SSLFactory.Mode.CLIENT, conf);
    clientFactory.init();
  }

  @AfterAll
  public static void cleanup() throws Exception {
    serverFactory.destroy();
    clientFactory.destroy();
    KeyStoreTestUtil.cleanupSSLConfig(keystoresDir, sslConfDir);
    FileUtil.fullyDelete(new File(BASEDIR));
  }

  @AfterEach
  public void closeAll() throws Exception {
    for (AutoCloseable c : toClose) {
      c.close();
    }
  }

  /** The two ends of a connected loopback socket with small buffers. */
  private Socket[] socketPair() throws IOException {
    ServerSocket ss = new ServerSocket();
    toClose.add(ss);
    ss.setReceiveBufferSize(4096);
    ss.bind(new java.net.InetSocketAddress(InetAddress.getLoopbackAddress(),
        0));
    Socket client = new Socket();
    toClose.add(client);
    client.setSendBufferSize(4096);
    client.setReceiveBufferSize(4096);
    client.connect(ss.getLocalSocketAddress());
    Socket server = ss.accept();
    toClose.add(server);
    server.setSendBufferSize(4096);
    return new Socket[] {client, server};
  }

  /** Handshake both ends, the server on another thread. */
  private TlsStreams[] tlsPair(Socket client, Socket server,
      OutputStream serverRawOut) throws Exception {
    SSLEngine serverEngine = serverFactory.createSSLEngine();
    SSLEngine clientEngine = clientFactory.createSSLEngine("localhost",
        server.getLocalPort());
    TlsStreams s = new TlsStreams(serverEngine, server.getInputStream(),
        serverRawOut != null ? serverRawOut : server.getOutputStream(),
        "client");
    TlsStreams c = new TlsStreams(clientEngine, client.getInputStream(),
        client.getOutputStream(), "server");
    toClose.add(s);
    toClose.add(c);
    ExecutorService pool = Executors.newSingleThreadExecutor();
    try {
      Future<?> f = pool.submit(() -> {
        s.handshake();
        return null;
      });
      c.handshake();
      f.get(30, TimeUnit.SECONDS);
    } finally {
      pool.shutdownNow();
    }
    assertEquals("TLSv1.3", clientEngine.getSession().getProtocol());
    return new TlsStreams[] {c, s};
  }

  /** A message: length, CRC of the payload, payload. */
  private static byte[] message(Random r) {
    byte[] payload = new byte[1 + r.nextInt(64 << 10)];
    r.nextBytes(payload);
    CRC32 crc = new CRC32();
    crc.update(payload);
    return ByteBuffer.allocate(12 + payload.length)
        .putInt(payload.length).putLong(crc.getValue()).put(payload).array();
  }

  /**
   * Both ends write and read at once, with two writer threads per end, as
   * the RPC client's senders share a connection with its reader. Every
   * 16 KB each side's key limit makes it send a KeyUpdate that requests one
   * back, and the 4 KB socket buffers keep both writers blocked most of
   * the time.
   * <p>
   * With SSLSocket on both ends this deadlocks within seconds: each
   * reader waits for the write lock that its blocked writer holds
   * (prototype/KeyUpdateDuplex.java on branch HADOOP-15977-tls-prototype).
   * With SSLSocket only on the writing side it fails with bad_record_mac.
   * Here every message must arrive intact.
   */
  @Test
  @Timeout(120)
  public void testFullDuplexWithKeyUpdates() throws Exception {
    Socket[] sockets = socketPair();
    TlsStreams[] tls = tlsPair(sockets[0], sockets[1], null);
    final int writersPerEnd = 2;
    final int messagesPerWriter = 150;
    ExecutorService pool = Executors.newCachedThreadPool();
    try {
      List<Future<Integer>> readers = new ArrayList<>();
      List<Future<?>> writers = new ArrayList<>();
      for (int end = 0; end < 2; end++) {
        final TlsStreams t = tls[end];
        for (int w = 0; w < writersPerEnd; w++) {
          final long seed = end * 100 + w;
          writers.add(pool.submit(() -> {
            Random r = new Random(seed);
            OutputStream out = t.getOutputStream();
            for (int i = 0; i < messagesPerWriter; i++) {
              out.write(message(r));  // one write per message
              out.flush();
            }
            return null;
          }));
        }
        readers.add(pool.submit(() -> {
          DataInputStream in = new DataInputStream(t.getInputStream());
          int n = 0;
          for (; n < writersPerEnd * messagesPerWriter; n++) {
            int len = in.readInt();
            long crc = in.readLong();
            byte[] payload = new byte[len];
            in.readFully(payload);
            CRC32 actual = new CRC32();
            actual.update(payload);
            assertEquals(crc, actual.getValue(), "message " + n);
          }
          return n;
        }));
      }
      for (Future<?> w : writers) {
        w.get(100, TimeUnit.SECONDS);
      }
      for (Future<Integer> r : readers) {
        assertEquals(writersPerEnd * messagesPerWriter,
            r.get(100, TimeUnit.SECONDS));
      }
    } finally {
      pool.shutdownNow();
    }
  }

  /** Writes the first few bytes of each write, then waits, then the rest. */
  private static final class StutteringOutputStream
      extends FilterOutputStream {
    private volatile boolean stutter;

    StutteringOutputStream(OutputStream out) {
      super(out);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      if (stutter && len > 10) {
        out.write(b, off, 10);
        out.flush();
        try {
          Thread.sleep(700);
        } catch (InterruptedException e) {
          throw new IOException(e);
        }
        out.write(b, off + 10, len - 10);
      } else {
        out.write(b, off, len);
      }
    }
  }

  /**
   * A read that times out part way through a TLS record (the RPC client
   * then sends a ping and reads again) must lose no bytes.
   */
  @Test
  @Timeout(60)
  public void testReadTimeoutInsideARecord() throws Exception {
    Socket[] sockets = socketPair();
    StutteringOutputStream serverOut =
        new StutteringOutputStream(sockets[1].getOutputStream());
    TlsStreams[] tls = tlsPair(sockets[0], sockets[1], serverOut);
    sockets[0].setSoTimeout(200);
    byte[] sent = new byte[3000];
    new Random(1).nextBytes(sent);
    serverOut.stutter = true;
    ExecutorService pool = Executors.newSingleThreadExecutor();
    try {
      Future<?> f = pool.submit(() -> {
        tls[1].getOutputStream().write(sent);
        tls[1].getOutputStream().flush();
        return null;
      });
      DataInputStream in = new DataInputStream(tls[0].getInputStream());
      byte[] received = new byte[sent.length];
      int timeouts = 0;
      int off = 0;
      while (off < received.length) {
        try {
          int n = in.read(received, off, received.length - off);
          assertEquals(true, n > 0, "read returned " + n);
          off += n;
        } catch (SocketTimeoutException e) {
          timeouts++;
        }
      }
      f.get(30, TimeUnit.SECONDS);
      assertEquals(true, timeouts > 0, "expected the read to time out");
      assertArrayEquals(sent, received);
    } finally {
      pool.shutdownNow();
    }
  }

  /** After close, the peer reads end of stream and writes fail. */
  @Test
  @Timeout(60)
  public void testClose() throws Exception {
    Socket[] sockets = socketPair();
    TlsStreams[] tls = tlsPair(sockets[0], sockets[1], null);
    tls[0].getOutputStream().write(new byte[] {1, 2, 3});
    tls[0].getOutputStream().flush();
    tls[0].close();
    DataInputStream in = new DataInputStream(tls[1].getInputStream());
    byte[] b = new byte[3];
    in.readFully(b);
    assertArrayEquals(new byte[] {1, 2, 3}, b);
    assertEquals(-1, in.read());
    assertThrows(IOException.class, () -> tls[0].getOutputStream().write(1));
  }
}
