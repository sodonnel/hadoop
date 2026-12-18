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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.PrivilegedExceptionAction;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.CommonConfigurationKeys;
import org.apache.hadoop.fs.CommonConfigurationKeysPublic;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.hadoop.test.GenericTestUtils;
import org.apache.hadoop.thirdparty.protobuf.ServiceException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Tests for the PROTOTYPE Netty RPC listener (HADOOP-15977), in plaintext.
 * The client is the unchanged RPC client.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
@ExtendWith(NettyLeakCheck.class)
public class TestRpcNetty extends TestRpcBase {
  static {
    // before any Netty buffer is created; see NettyLeakCheck
    NettyLeakCheck.install();
  }

  private static final Logger LOG =
      LoggerFactory.getLogger(TestRpcNetty.class);

  /** Server and client configuration; subclasses add TLS. */
  protected Configuration newConf() {
    setupConf();
    Configuration c = new Configuration(conf);
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, true);
    // fail fast instead of retrying connection failures
    c.setInt(CommonConfigurationKeysPublic.IPC_CLIENT_CONNECT_MAX_RETRIES_KEY,
        0);
    return c;
  }

  protected static InetSocketAddress localhost(int port) {
    return new InetSocketAddress("localhost", port);
  }

  protected static String randomString(Random r, int length) {
    StringBuilder sb = new StringBuilder(length);
    for (int i = 0; i < length; i++) {
      sb.append((char) ('a' + r.nextInt(26)));
    }
    return sb.toString();
  }

  protected static void assertEcho(TestRpcService proxy, String msg)
      throws ServiceException {
    assertEquals(msg, convert(proxy.echo(null, newEchoRequest(msg))));
  }

  static int countThreadsNamed(String prefix) {
    int n = 0;
    for (Thread t : Thread.getAllStackTraces().keySet()) {
      if (t.isAlive() && t.getName().startsWith(prefix)) {
        n++;
      }
    }
    return n;
  }

  @Test
  public void testEcho() throws Exception {
    Configuration c = newConf();
    Server server = setupTestServer(c, 2);
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), c);
      proxy.ping(null, newEmptyRequest());
      assertEcho(proxy, "hello");
      assertTrue(countThreadsNamed("IPC Server netty reader") > 0,
          "expected the Netty listener to serve the call");
    } finally {
      stop(server, proxy);
    }
  }

  /**
   * Connect clients as different users, so each gets its own connection,
   * and return how many event loops the server then runs.
   */
  private int eventLoopsAfterConnecting(Configuration c, int clients)
      throws Exception {
    Server server = setupTestServer(c, 2);
    TestRpcService[] proxies = new TestRpcService[clients];
    try {
      for (int i = 0; i < clients; i++) {
        final TestRpcService p = UserGroupInformation
            .createUserForTesting("loop-user-" + i, new String[0])
            .doAs((PrivilegedExceptionAction<TestRpcService>) () ->
                getClient(localhost(server.getPort()), c));
        proxies[i] = p;
        assertEcho(p, "client " + i);
      }
      assertEquals(clients, server.getNumOpenConnections());
      // Netty starts a loop's thread when its first connection arrives, and
      // gives connections to the loops in turn.
      return countThreadsNamed(
          "IPC Server netty reader on port " + server.getPort() + "-");
    } finally {
      stop(server, proxies);
    }
  }

  /** ipc.server.netty.event-loop.threads sets the number of event loops. */
  @Test
  public void testEventLoopThreads() throws Exception {
    Configuration c = newConf();
    c.setInt(CommonConfigurationKeys.IPC_SERVER_RPC_READ_THREADS_KEY, 1);
    c.setInt(CommonConfigurationKeys.IPC_SERVER_NETTY_EVENT_LOOP_THREADS_KEY,
        3);
    assertEquals(3, eventLoopsAfterConnecting(c, 5));
  }

  /**
   * Without it, ipc.server.read.threadpool.size is used, but no fewer
   * than 4: one loop, the read pool's default, is too few.
   */
  @Test
  public void testEventLoopThreadsDefault() throws Exception {
    Configuration c = newConf();
    assertEquals(4, eventLoopsAfterConnecting(c, 6));
    c.setInt(CommonConfigurationKeys.IPC_SERVER_RPC_READ_THREADS_KEY, 2);
    assertEquals(4, eventLoopsAfterConnecting(c, 6));
    c.setInt(CommonConfigurationKeys.IPC_SERVER_RPC_READ_THREADS_KEY, 5);
    assertEquals(5, eventLoopsAfterConnecting(c, 7));
  }

  @Test
  public void testNegativeEventLoopThreadsRejected() throws Exception {
    Configuration c = newConf();
    c.setInt(CommonConfigurationKeys.IPC_SERVER_NETTY_EVENT_LOOP_THREADS_KEY,
        -1);
    IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
        () -> newServerBuilder(c).build());
    assertTrue(e.getMessage().contains(
        CommonConfigurationKeys.IPC_SERVER_NETTY_EVENT_LOOP_THREADS_KEY),
        e.getMessage());
  }

  /**
   * SO_RCVBUF that the OS gives a listening socket with this setting
   * (0: not set). The OS may round, double (Linux) or cap the value.
   */
  private static int referenceReceiveBuffer(int size) throws IOException {
    try (java.nio.channels.ServerSocketChannel ss =
        java.nio.channels.ServerSocketChannel.open()) {
      if (size > 0) {
        ss.setOption(java.net.StandardSocketOptions.SO_RCVBUF, size);
      }
      ss.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
      return ss.getOption(java.net.StandardSocketOptions.SO_RCVBUF);
    }
  }

  /** The listening socket's SO_RCVBUF with the setting (null: unset). */
  private int listenerReceiveBuffer(boolean netty, String size)
      throws Exception {
    Configuration c = newConf();
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, netty);
    if (size != null) {
      c.set(CommonConfigurationKeys.IPC_SERVER_SOCKET_RECV_BUFFER_SIZE_KEY,
          size);
    }
    Server server = setupTestServer(c, 1);
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), c);
      assertEcho(proxy, "hello");
      return server.getListenerReceiveBufferSize();
    } finally {
      stop(server, proxy);
    }
  }

  /**
   * ipc.server.socket.recv.buffer.size sets SO_RCVBUF on the listening
   * socket, before bind, with both listeners; unset or 0, the OS default
   * is kept. Accepted connections inherit it, but how the OS then sizes
   * them varies (macOS gives loopback connections a floor of about 320 KB
   * and auto-tunes them), so the test compares the listening socket with
   * a plain JDK one given the same setting.
   */
  @Test
  public void testSocketReceiveBufferSize() throws Exception {
    int osDefault = referenceReceiveBuffer(0);
    int configured = referenceReceiveBuffer(96 * 1024);
    assumeTrue(osDefault != configured,
        "the OS gives 96k and the default the same buffer");
    for (boolean netty : new boolean[] {false, true}) {
      String which = netty ? "netty" : "nio";
      assertEquals(osDefault, listenerReceiveBuffer(netty, null), which);
      assertEquals(osDefault, listenerReceiveBuffer(netty, "0"), which);
      assertEquals(configured, listenerReceiveBuffer(netty, "96k"), which);
    }
  }

  @Test
  public void testNegativeSocketReceiveBufferSizeRejected() throws Exception {
    Configuration c = newConf();
    c.setLong(CommonConfigurationKeys.IPC_SERVER_SOCKET_RECV_BUFFER_SIZE_KEY,
        -1);
    IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
        () -> newServerBuilder(c).build());
    assertTrue(e.getMessage().contains(
        CommonConfigurationKeys.IPC_SERVER_SOCKET_RECV_BUFFER_SIZE_KEY),
        e.getMessage());
  }

  /** SO_SNDBUF of a connection to a server given setSocketSendBufSize(). */
  private int connectionSendBuffer(boolean netty, int size) throws Exception {
    Configuration c = newConf();
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, netty);
    RPC.Server server = newServerBuilder(c).build();
    if (size != 0) {
      // as its callers do, after the server and its listener are built
      server.setSocketSendBufSize(size);
    }
    server.start();
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), c);
      assertEcho(proxy, "send buffer");
      int[] sizes = server.getConnectionSendBufferSizes();
      assertEquals(1, sizes.length);
      return sizes[0];
    } finally {
      stop(server, proxy);
    }
  }

  /**
   * Server.setSocketSendBufSize() sets SO_SNDBUF on accepted connections
   * with both listeners. The OS may round the value, so the Netty listener
   * is compared with the NIO listener given the same setting.
   */
  @Test
  public void testSocketSendBufferSize() throws Exception {
    final int size = 16 * 1024;
    int nioDefault = connectionSendBuffer(false, 0);
    int nioConfigured = connectionSendBuffer(false, size);
    assumeTrue(nioDefault != nioConfigured,
        "the OS gives 16k and the default the same buffer");
    assertEquals(nioConfigured, connectionSendBuffer(true, size));
  }

  /** With the switch off the built-in NIO listener is used. */
  @Test
  public void testSwitchOffUsesNioListener() throws Exception {
    Configuration c = newConf();
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, false);
    int nettyBefore = countThreadsNamed("IPC Server netty");
    Server server = setupTestServer(c, 1);
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), c);
      assertEcho(proxy, "nio");
      assertEquals(nettyBefore, countThreadsNamed("IPC Server netty"));
      assertTrue(countThreadsNamed("Socket Reader #") > 0);
    } finally {
      stop(server, proxy);
    }
  }

  /**
   * Many threads share one connection, so one read can hold several
   * requests, or end part way through one.
   */
  @Test
  public void testPipelinedCallsOnOneConnection() throws Exception {
    Configuration c = newConf();
    c.setInt(CommonConfigurationKeys.IPC_SERVER_RPC_READ_THREADS_KEY, 1);
    c.setInt(
        CommonConfigurationKeys.IPC_SERVER_NETTY_EVENT_LOOP_THREADS_KEY, 1);
    Server server = setupTestServer(c, 4);
    TestRpcService proxy = null;
    ExecutorService pool = Executors.newFixedThreadPool(16);
    try {
      final TestRpcService p = getClient(localhost(server.getPort()), c);
      proxy = p;
      List<Future<?>> futures = new ArrayList<>();
      for (int t = 0; t < 16; t++) {
        final long seed = t;
        futures.add(pool.submit(() -> {
          Random r = new Random(seed);
          for (int i = 0; i < 200; i++) {
            assertEcho(p, randomString(r, 1 + r.nextInt(20000)));
          }
          return null;
        }));
      }
      for (Future<?> f : futures) {
        f.get();
      }
    } finally {
      pool.shutdownNow();
      stop(server, proxy);
    }
  }

  /** Large responses through a small send buffer are written in pieces. */
  @Test
  public void testLargeResponsesWithSmallSendBuffer() throws Exception {
    Configuration c = newConf();
    RPC.Server server = newServerBuilder(c).setNumHandlers(4).build();
    server.setSocketSendBufSize(4096);
    server.start();
    TestRpcService proxy = null;
    ExecutorService pool = Executors.newFixedThreadPool(8);
    try {
      final TestRpcService p = getClient(localhost(server.getPort()), c);
      proxy = p;
      List<Future<?>> futures = new ArrayList<>();
      for (int t = 0; t < 8; t++) {
        final long seed = t;
        futures.add(pool.submit(() -> {
          Random r = new Random(seed);
          for (int i = 0; i < 5; i++) {
            assertEcho(p, randomString(r, (1 << 20) + r.nextInt(3 << 20)));
          }
          return null;
        }));
      }
      for (Future<?> f : futures) {
        f.get();
      }
    } finally {
      pool.shutdownNow();
      stop(server, proxy);
    }
  }

  /** The client pings on read timeouts while a call is slow. */
  @Test
  public void testSlowCallWithPings() throws Exception {
    Configuration c = newConf();
    c.setBoolean(CommonConfigurationKeys.IPC_CLIENT_PING_KEY, true);
    c.setInt(CommonConfigurationKeys.IPC_PING_INTERVAL_KEY, 300);
    Server server = setupTestServer(c, 2);
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), c);
      proxy.sleep(null, newSleepRequest(3000));
      assertEcho(proxy, "still connected");
    } finally {
      stop(server, proxy);
    }
  }

  /** ipc.server.max.connections is enforced. */
  @Test
  public void testMaxConnections() throws Exception {
    Configuration c = newConf();
    c.setInt(CommonConfigurationKeysPublic.IPC_SERVER_MAX_CONNECTIONS_KEY, 1);
    Server server = setupTestServer(c, 1);
    TestRpcService first = null;
    TestRpcService second = null;
    try {
      first = getClient(localhost(server.getPort()), c);
      assertEcho(first, "first");
      // A different connection id (here, the max idle time) gets its own
      // connection, which must be dropped.
      Configuration c2 = new Configuration(c);
      c2.setInt(
          CommonConfigurationKeysPublic.IPC_CLIENT_CONNECTION_MAXIDLETIME_KEY,
          c.getInt(
              CommonConfigurationKeysPublic.IPC_CLIENT_CONNECTION_MAXIDLETIME_KEY,
              10000) + 1);
      second = getClient(localhost(server.getPort()), c2);
      final TestRpcService p = second;
      assertThrows(ServiceException.class,
          () -> p.ping(null, newEmptyRequest()));
      assertEquals(1, server.getNumOpenConnections());
      assertEquals(1, server.getNumDroppedConnections());
      assertEcho(first, "first still works");
    } finally {
      stop(server, first, second);
    }
  }


  /**
   * A TCP proxy that forwards both ways until the client has sent
   * {@link #STALL_AFTER} bytes, then stops reading what the server sends, so
   * the server's responses get stuck in its socket. Forwarding at first lets
   * a TLS handshake finish: request data, and so any response, comes after
   * it.
   */
  static class StallingProxy implements AutoCloseable {
    static final long STALL_AFTER = 64 * 1024;
    private final ServerSocket listen;
    private final List<Socket> sockets = new ArrayList<>();
    private final AtomicLong sentToServer = new AtomicLong();

    StallingProxy(int serverPort) throws IOException {
      listen = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
      Thread acceptor = new Thread(() -> {
        try {
          Socket client = listen.accept();
          Socket server = new Socket();
          // keep the proxy's buffering small so the server stalls quickly
          server.setReceiveBufferSize(4096);
          server.connect(new InetSocketAddress(
              InetAddress.getLoopbackAddress(), serverPort));
          synchronized (sockets) {
            sockets.add(client);
            sockets.add(server);
          }
          Thread down = new Thread(() -> forwardUntilStalled(server, client),
              "StallingProxy-down");
          down.setDaemon(true);
          down.start();
          InputStream in = client.getInputStream();
          OutputStream out = server.getOutputStream();
          byte[] b = new byte[8192];
          for (int n; (n = in.read(b)) >= 0;) {
            out.write(b, 0, n);
            sentToServer.addAndGet(n);
          }
        } catch (IOException e) {
          // closed
        }
      }, "StallingProxy-up");
      acceptor.setDaemon(true);
      acceptor.start();
    }

    private void forwardUntilStalled(Socket server, Socket client) {
      try {
        InputStream in = server.getInputStream();
        OutputStream out = client.getOutputStream();
        byte[] b = new byte[4096];
        while (sentToServer.get() < STALL_AFTER) {
          int n = in.read(b);
          if (n < 0) {
            return;
          }
          out.write(b, 0, n);
        }
        // stalled: never read from the server again
      } catch (IOException e) {
        // closed
      }
    }

    int getPort() {
      return listen.getLocalPort();
    }

    @Override
    public void close() throws IOException {
      listen.close();
      synchronized (sockets) {
        for (Socket s : sockets) {
          s.close();
        }
      }
    }
  }

  /**
   * Make calls whose large responses the client never reads, and return
   * once the server has received them; the caller checks that the server
   * closes the connection.
   */
  private void stallResponse(RPC.Server server, Configuration c,
      StallingProxy proxy, ExecutorService pool, int calls, int size)
      throws Exception {
    final TestRpcService client = getClient(localhost(proxy.getPort()), c);
    for (int i = 0; i < calls; i++) {
      final long seed = i;
      pool.submit(() -> {
        try {
          client.echo(null, newEchoRequest(
              randomString(new Random(seed), size)));
        } catch (Exception e) {
          // expected once the connection is closed
        }
      });
    }
    // Wait for the server (fresh for each test) to take every call. Waiting
    // for an open connection could miss one the server closes very quickly.
    GenericTestUtils.waitFor(() -> server.getTotalRequests() >= calls,
        20, 20000);
  }

  /**
   * A response stuck for longer than the purge interval closes the
   * connection (the NIO Responder's purge), so a client that stops reading
   * cannot hold server memory forever. Run with both listeners.
   */
  @Test
  public void testStuckResponseIsPurged() throws Exception {
    for (boolean netty : new boolean[] {false, true}) {
      Configuration c = newConf();
      c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, netty);
      RPC.Server server = newServerBuilder(c).setNumHandlers(1).build();
      server.setSocketSendBufSize(4096);
      server.setPurgeIntervalForTesting(TimeUnit.SECONDS.toNanos(1));
      server.start();
      ExecutorService pool = Executors.newSingleThreadExecutor();
      try (StallingProxy proxy = new StallingProxy(server.getPort())) {
        stallResponse(server, c, proxy, pool, 1, 8 << 20);
        // still open while the response is stuck but younger than the purge
        Thread.sleep(300);
        assertEquals(1, server.getNumOpenConnections());
        GenericTestUtils.waitFor(() -> server.getNumOpenConnections() == 0,
            100, 20000);
      } finally {
        pool.shutdownNow();
        server.stop();
      }
    }
  }

  /**
   * With ipc.server.netty.max-queued-response-bytes set, a connection is
   * closed as soon as a response is ready while the limit is already
   * queued, without waiting for the purge interval.
   */
  @Test
  public void testQueuedResponseLimitClosesConnection() throws Exception {
    Configuration c = newConf();
    c.setLong(
        CommonConfigurationKeys.IPC_SERVER_NETTY_MAX_QUEUED_RESPONSE_BYTES_KEY,
        1 << 20);
    RPC.Server server = newServerBuilder(c).setNumHandlers(1).build();
    server.setSocketSendBufSize(4096);
    server.start();   // purge interval stays at its 15 minute default
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try (StallingProxy proxy = new StallingProxy(server.getPort())) {
      // two 2 MB responses: the first is queued, the second exceeds 1 MB
      stallResponse(server, c, proxy, pool, 2, 2 << 20);
      GenericTestUtils.waitFor(() -> server.getNumOpenConnections() == 0,
          100, 20000);
    } finally {
      pool.shutdownNow();
      server.stop();
    }
  }

  /** The limit does not stop a reading client getting a larger response. */
  @Test
  public void testQueuedResponseLimitAllowsLargeResponse() throws Exception {
    Configuration c = newConf();
    c.setLong(
        CommonConfigurationKeys.IPC_SERVER_NETTY_MAX_QUEUED_RESPONSE_BYTES_KEY,
        1 << 20);
    RPC.Server server = newServerBuilder(c).setNumHandlers(2).build();
    server.setSocketSendBufSize(4096);
    server.start();
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), c);
      for (int i = 0; i < 3; i++) {
        assertEcho(proxy, randomString(new Random(i), 4 << 20));
      }
    } finally {
      stop(server, proxy);
    }
  }

  /**
   * The limit counts responses the client has yet to read, not responses
   * that are waiting for their event loop. While a loop is blocked in
   * callQueue.put() (full queue) it cannot write, so the responses the
   * handlers complete meanwhile wait for it. A client that is reading must
   * not be disconnected for those.
   */
  @Test
  public void testQueuedResponseLimitWhileEventLoopBlocked()
      throws Exception {
    Configuration c = newConf();
    c.setInt(CommonConfigurationKeys.IPC_SERVER_RPC_READ_THREADS_KEY, 1);
    c.setInt(
        CommonConfigurationKeys.IPC_SERVER_NETTY_EVENT_LOOP_THREADS_KEY, 1);
    // one handler with a queue of one call, so the loop blocks on the rest
    c.setInt(CommonConfigurationKeys.IPC_SERVER_HANDLER_QUEUE_SIZE_KEY, 1);
    // smaller than one response
    c.setLong(
        CommonConfigurationKeys.IPC_SERVER_NETTY_MAX_QUEUED_RESPONSE_BYTES_KEY,
        16);
    RPC.Server server = newServerBuilder(c).setNumHandlers(1).build();
    server.start();
    TestRpcService proxy = null;
    ExecutorService pool = Executors.newFixedThreadPool(8);
    try {
      final TestRpcService p = getClient(localhost(server.getPort()), c);
      proxy = p;
      assertEcho(p, "connect");
      // All on one connection. Each takes long enough for the rest to
      // arrive and be read together, so the loop blocks on one after
      // another without returning to write the responses in between.
      List<Future<?>> futures = new ArrayList<>();
      for (int i = 0; i < 8; i++) {
        futures.add(pool.submit(() -> {
          p.sleep(null, newSleepRequest(200));
          return null;
        }));
      }
      for (Future<?> f : futures) {
        f.get();
      }
    } finally {
      pool.shutdownNow();
      stop(server, proxy);
    }
  }

  private static boolean isBlockedInCallQueuePut(String threadPrefix) {
    for (Map.Entry<Thread, StackTraceElement[]> e
        : Thread.getAllStackTraces().entrySet()) {
      if (!e.getKey().getName().startsWith(threadPrefix)) {
        continue;
      }
      for (StackTraceElement f : e.getValue()) {
        if (f.getClassName().equals(CallQueueManager.class.getName())
            && f.getMethodName().equals("put")) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * An event loop blocked in callQueue.put() (full queue, busy handler)
   * must still end when the server stops, as the NIO Reader threads do
   * when interrupted.
   */
  @Test
  public void testStopWithEventLoopBlockedOnFullCallQueue() throws Exception {
    Configuration c = newConf();
    c.setInt(CommonConfigurationKeys.IPC_SERVER_RPC_READ_THREADS_KEY, 1);
    c.setInt(
        CommonConfigurationKeys.IPC_SERVER_NETTY_EVENT_LOOP_THREADS_KEY, 1);
    // one handler with a queue of one call
    c.setInt(CommonConfigurationKeys.IPC_SERVER_HANDLER_QUEUE_SIZE_KEY, 1);
    RPC.Server server = newServerBuilder(c).setNumHandlers(1).build();
    server.start();
    final String loop = "IPC Server netty reader on port " + server.getPort();
    final TestRpcService proxy = getClient(localhost(server.getPort()), c);
    ExecutorService pool = Executors.newFixedThreadPool(4);
    try {
      // one call in the handler, one in the queue, the rest block the loop
      for (int i = 0; i < 4; i++) {
        pool.submit(() -> {
          try {
            proxy.sleep(null, newSleepRequest(60000));
          } catch (Exception e) {
            // expected when the server stops
          }
        });
      }
      GenericTestUtils.waitFor(() -> isBlockedInCallQueuePut(loop),
          50, 20000);
      long start = System.nanoTime();
      server.stop();
      GenericTestUtils.waitFor(() -> countThreadsNamed(loop) == 0,
          100, 15000);
      LOG.info("Netty threads ended {} ms after stop() began",
          TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));
    } finally {
      pool.shutdownNow();
      RPC.stopProxy(proxy);
      server.stop();
    }
  }

  /**
   * ipc.server.read.connection-queue.size: while a reader is blocked (here
   * in callQueue.put()), at most that many new connections are accepted
   * for it, and the rest wait in the listen backlog until it catches up.
   * For NIO the Listener blocks putting to the Reader's queue; for Netty
   * the AcceptGate stops accepting. Run with both listeners; with Netty,
   * also check the number handed to the blocked loop.
   */
  @Test
  public void testConnectionQueueLimitWhileReaderBlocked() throws Exception {
    final int queueSize = 2;
    final int newConnections = 6;
    for (boolean netty : new boolean[] {false, true}) {
      Configuration c = newConf();
      c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, netty);
      c.setInt(CommonConfigurationKeys.IPC_SERVER_RPC_READ_THREADS_KEY, 1);
      c.setInt(
          CommonConfigurationKeys.IPC_SERVER_NETTY_EVENT_LOOP_THREADS_KEY, 1);
      c.setInt(
          CommonConfigurationKeys.IPC_SERVER_RPC_READ_CONNECTION_QUEUE_SIZE_KEY,
          queueSize);
      // one handler with a queue of one call
      c.setInt(CommonConfigurationKeys.IPC_SERVER_HANDLER_QUEUE_SIZE_KEY, 1);
      RPC.Server server = newServerBuilder(c).setNumHandlers(1).build();
      server.start();
      boolean usesNetty = countThreadsNamed(
          "IPC Server netty acceptor on port " + server.getPort()) > 0;
      final String reader = usesNetty
          ? "IPC Server netty reader on port " + server.getPort()
          // named after the configured port, here 0
          : "Socket Reader #1 for port ";
      final TestRpcService proxy = getClient(localhost(server.getPort()), c);
      ExecutorService pool = Executors.newFixedThreadPool(3);
      List<Socket> sockets = new ArrayList<>();
      try {
        // one call in the handler, one in the queue, one blocks the reader
        // until the first ends
        List<Future<?>> calls = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
          calls.add(pool.submit(() -> {
            proxy.sleep(null, newSleepRequest(3000));
            return null;
          }));
        }
        GenericTestUtils.waitFor(() -> isBlockedInCallQueuePut(reader),
            50, 20000);
        // TCP connects complete from the listen backlog even when the
        // server does not accept them
        for (int i = 0; i < newConnections; i++) {
          sockets.add(new Socket("localhost", server.getPort()));
        }
        if (usesNetty) {
          GenericTestUtils.waitFor(
              () -> server.getNettyPendingConnections() >= queueSize,
              20, 5000);
          Thread.sleep(500);
          assertEquals(queueSize, server.getNettyPendingConnections(),
              "connections handed to the blocked event loop");
        }
        // when the first call ends, the reader puts the third and is free
        calls.get(0).get(30, TimeUnit.SECONDS);
        // once the reader catches up, every connection is taken up
        GenericTestUtils.waitFor(
            () -> server.getNumOpenConnections() == 1 + newConnections,
            50, 20000);
        assertEquals(0, server.getNettyPendingConnections());
      } finally {
        for (Socket sock : sockets) {
          sock.close();
        }
        pool.shutdownNow();
        RPC.stopProxy(proxy);
        server.stop();
      }
    }
  }

  @Test
  public void testConnectionQueueSizeMustBePositive() throws Exception {
    Configuration c = newConf();
    c.setInt(
        CommonConfigurationKeys.IPC_SERVER_RPC_READ_CONNECTION_QUEUE_SIZE_KEY,
        0);
    IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
        () -> newServerBuilder(c).build());
    assertTrue(e.getMessage().contains(CommonConfigurationKeys
        .IPC_SERVER_RPC_READ_CONNECTION_QUEUE_SIZE_KEY), e.getMessage());
  }

  /** Stopping the server closes connections and ends the Netty threads. */
  @Test
  public void testStopReleasesThreads() throws Exception {
    Configuration c = newConf();
    c.setInt(CommonConfigurationKeys.IPC_SERVER_RPC_READ_THREADS_KEY, 4);
    int before = countThreadsNamed("IPC Server netty");
    Server server = setupTestServer(c, 1);
    TestRpcService proxy = getClient(localhost(server.getPort()), c);
    assertEcho(proxy, "hello");
    assertEquals(1, server.getNumOpenConnections());
    stop(server, proxy);
    GenericTestUtils.waitFor(() -> countThreadsNamed("IPC Server netty") == before,
        100, 10000);
    assertEquals(0, server.getNumOpenConnections());
  }
}
