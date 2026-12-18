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

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;

import org.apache.hadoop.classification.InterfaceAudience;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * TLS over the blocking streams of a connected socket, driven by a JDK
 * {@link SSLEngine}. The engine implements the protocol (handshake, record
 * protection, KeyUpdate, alerts); this class only moves bytes between the
 * engine and the socket. PROTOTYPE (HADOOP-15977).
 * <p>
 * This replaces {@link javax.net.ssl.SSLSocket} for the RPC client, which
 * reads on one thread while other threads write. Under that load SSLSocket
 * fails during TLS 1.3 KeyUpdate in two ways:
 * <ul>
 * <li>Key race: SSLSocket's KeyUpdate producer derives the next key outside
 * its record lock, so the writer's own KeyUpdate (at its key limit) and the
 * reader's reply to the peer's update_requested can both send a KeyUpdate
 * but install the same key, and the peer fails with bad_record_mac.
 * SSLEngine produces all output inside wrap(), which is serialized here
 * (and inside the engine), so the two cannot interleave.</li>
 * <li>Deadlock: SSLSocket's reader must take the write lock to send its
 * KeyUpdate reply. If a writer holds it, blocked on a full socket because
 * the peer is doing the same, neither side reads again.</li>
 * </ul>
 * The deadlock is avoided by never letting the reader wait for the writer.
 * When decrypting leaves the engine with output to send (NEED_WRAP), the
 * reader sets {@link #wrapPending} and sends it only if the write lock is
 * free. Otherwise it goes back to reading, and the thread holding the lock
 * sends the output before releasing it (see {@link #unlockWrite()}).
 * Whichever thread wraps, the engine emits its pending KeyUpdate ahead of
 * any further application data.
 * <p>
 * Locks, always taken in this order: {@link #writeLock} (only ever with
 * tryLock by the reader), then {@link #readLock}, then {@link #engineLock}.
 * No socket I/O is done under engineLock.
 */
@InterfaceAudience.Private
final class TlsStreams implements Closeable {
  private static final Logger LOG = LoggerFactory.getLogger(TlsStreams.class);
  private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

  private final SSLEngine engine;
  private final InputStream rawIn;
  private final OutputStream rawOut;
  private final Object peer;  // for messages

  /** Serializes wrap and unwrap; never held during socket I/O. */
  private final Object engineLock = new Object();

  /** Held while reading; there is one reading thread. */
  private final Object readLock = new Object();
  /** Read mode: bytes from the socket not yet decrypted. */
  private ByteBuffer netIn;
  /** Read mode: decrypted bytes not yet returned. */
  private ByteBuffer appIn;
  /** The peer sent close_notify or the socket reached end of stream. */
  private boolean inboundDone;

  /**
   * Held while wrapping and writing, so records reach the socket in the
   * order the engine produced them.
   */
  private final ReentrantLock writeLock = new ReentrantLock();
  /** Write mode buffer for one wrap's output; guarded by writeLock. */
  private ByteBuffer netOut;
  /**
   * The engine has output to send that no writer has sent yet, such as a
   * KeyUpdate reply produced by the reader. Set before trying the write
   * lock, and checked by every holder of the write lock after releasing it,
   * so it cannot be left unsent.
   */
  private volatile boolean wrapPending;

  private final AtomicBoolean closed = new AtomicBoolean();
  private final InputStream in = new TlsInputStream();
  private final OutputStream out = new TlsOutputStream();

  /**
   * @param engine a client or server mode engine, not yet used.
   * @param rawIn the socket's input stream. Its read timeout applies to
   *              the handshake and to every read.
   * @param rawOut the socket's output stream.
   * @param peer the remote address, for messages.
   */
  TlsStreams(SSLEngine engine, InputStream rawIn, OutputStream rawOut,
      Object peer) {
    this.engine = engine;
    this.rawIn = rawIn;
    this.rawOut = rawOut;
    this.peer = peer;
    int packetSize = engine.getSession().getPacketBufferSize();
    this.netIn = ByteBuffer.allocate(packetSize);
    this.netIn.flip();
    this.appIn = ByteBuffer.allocate(
        engine.getSession().getApplicationBufferSize());
    this.appIn.flip();
    this.netOut = ByteBuffer.allocate(packetSize);
  }

  /**
   * Complete the TLS handshake. Call once, before the streams are used.
   * @throws IOException if the handshake fails or the socket read times out.
   */
  void handshake() throws IOException {
    engine.beginHandshake();
    writeLock.lock();
    try {
      synchronized (readLock) {
        while (true) {
          HandshakeStatus hs = handshakeStatus();
          switch (hs) {
          case NEED_WRAP:
            wrapOnce(EMPTY);
            rawOut.flush();
            break;
          case NEED_UNWRAP:
          case NEED_UNWRAP_AGAIN:
            if (!unwrapOnce()) {
              throw new SSLException("Connection to " + peer
                  + " closed during the TLS handshake");
            }
            if (appIn.hasRemaining()) {
              // the server cannot send RPC data before the client speaks
              throw new SSLException("Unexpected data from " + peer
                  + " during the TLS handshake");
            }
            break;
          case NEED_TASK:
            runTasks();
            break;
          default:  // NOT_HANDSHAKING or FINISHED
            return;
          }
        }
      }
    } finally {
      unlockWrite();
    }
  }

  SSLEngine getEngine() {
    return engine;
  }

  InputStream getInputStream() {
    return in;
  }

  OutputStream getOutputStream() {
    return out;
  }

  private HandshakeStatus handshakeStatus() {
    synchronized (engineLock) {
      return engine.getHandshakeStatus();
    }
  }

  private void runTasks() {
    Runnable task;
    while ((task = engine.getDelegatedTask()) != null) {
      task.run();
    }
  }

  private static ByteBuffer enlarge(ByteBuffer buf, int atLeast) {
    return ByteBuffer.allocate(Math.max(atLeast, buf.capacity() * 2));
  }

  // ---- inbound; callers hold readLock ----

  /**
   * Decrypt one record into appIn, which must be empty, reading from the
   * socket when netIn holds no whole record. A record may carry no
   * application data (handshake, KeyUpdate, NewSessionTicket).
   * @return false at the end of the stream.
   */
  private boolean unwrapOnce() throws IOException {
    while (true) {
      SSLEngineResult result;
      appIn.clear();
      try {
        synchronized (engineLock) {
          result = engine.unwrap(netIn, appIn);
        }
      } finally {
        appIn.flip();
      }
      switch (result.getStatus()) {
      case OK:
        afterUnwrap(result.getHandshakeStatus());
        return true;
      case CLOSED:
        inboundDone = true;  // close_notify from the peer
        return false;
      case BUFFER_OVERFLOW:
        appIn = enlarge(appIn,
            engine.getSession().getApplicationBufferSize());
        appIn.flip();
        break;
      case BUFFER_UNDERFLOW:
        if (!readFromSocket()) {
          inboundDone = true;
          return false;
        }
        break;
      default:
        throw new IllegalStateException("Unexpected " + result);
      }
    }
  }

  /** Act on what the engine needs after decrypting a record. */
  private void afterUnwrap(HandshakeStatus hs) throws IOException {
    if (hs == HandshakeStatus.NEED_TASK) {
      runTasks();
      hs = handshakeStatus();
    }
    if (hs == HandshakeStatus.NEED_WRAP) {
      // For example the reply to a KeyUpdate with update_requested. Send
      // it now if no one is writing; otherwise the writer sends it, and the
      // reader goes back to reading rather than waiting for the writer.
      wrapPending = true;
      if (writeLock.tryLock()) {
        unlockWrite();
      }
    }
  }

  /**
   * Read more bytes from the socket into netIn.
   * @return false at the end of the stream.
   */
  private boolean readFromSocket() throws IOException {
    netIn.compact();  // write mode
    try {
      if (!netIn.hasRemaining()) {
        ByteBuffer bigger = enlarge(netIn,
            engine.getSession().getPacketBufferSize());
        netIn.flip();
        bigger.put(netIn);
        netIn = bigger;
      }
      int n = rawIn.read(netIn.array(),
          netIn.arrayOffset() + netIn.position(), netIn.remaining());
      if (n < 0) {
        return false;
      }
      netIn.position(netIn.position() + n);
      return true;
    } finally {
      // back to read mode, also when the read times out (the client's
      // ping logic retries the read), so no bytes are lost
      netIn.flip();
    }
  }

  private int read(byte[] b, int off, int len) throws IOException {
    if (len == 0) {
      return 0;
    }
    synchronized (readLock) {
      while (!appIn.hasRemaining()) {
        if (inboundDone || !unwrapOnce()) {
          return -1;
        }
      }
      int n = Math.min(len, appIn.remaining());
      appIn.get(b, off, n);
      return n;
    }
  }

  // ---- outbound; callers hold writeLock ----

  /**
   * Wrap once and write the output. The engine puts any handshake output
   * it has pending (a KeyUpdate) ahead of the application data, consuming
   * none of src for that call.
   */
  private void wrapOnce(ByteBuffer src) throws IOException {
    while (true) {
      SSLEngineResult result;
      netOut.clear();
      try {
        synchronized (engineLock) {
          result = engine.wrap(src, netOut);
        }
      } finally {
        netOut.flip();
      }
      switch (result.getStatus()) {
      case BUFFER_OVERFLOW:
        netOut = enlarge(netOut, engine.getSession().getPacketBufferSize());
        continue;
      case OK:
      case CLOSED:
        break;
      default:
        throw new IllegalStateException("Unexpected " + result);
      }
      if (netOut.hasRemaining()) {
        rawOut.write(netOut.array(), netOut.arrayOffset() + netOut.position(),
            netOut.remaining());
      }
      if (result.getHandshakeStatus() == HandshakeStatus.NEED_TASK) {
        runTasks();
      }
      if (result.getStatus() == SSLEngineResult.Status.CLOSED
          && src.hasRemaining()) {
        throw new SSLException("TLS connection to " + peer + " is closed");
      }
      return;
    }
  }

  /** Send whatever handshake output the engine has pending. */
  private void flushHandshake() throws IOException {
    boolean wrote = false;
    while (handshakeStatus() == HandshakeStatus.NEED_WRAP) {
      wrapOnce(EMPTY);
      wrote = true;
    }
    if (wrote) {
      rawOut.flush();
    }
  }

  /**
   * Release the write lock, first sending any output the reader left
   * pending. A reader that set {@link #wrapPending} after this thread
   * checked it found the lock held, so check again after releasing and
   * send it if no one else has taken the lock.
   */
  private void unlockWrite() throws IOException {
    while (true) {
      try {
        if (wrapPending) {
          wrapPending = false;
          flushHandshake();
        }
      } finally {
        writeLock.unlock();
      }
      if (!wrapPending || !writeLock.tryLock()) {
        return;
      }
    }
  }

  private void write(byte[] b, int off, int len) throws IOException {
    ByteBuffer src = ByteBuffer.wrap(b, off, len);
    writeLock.lock();
    try {
      while (src.hasRemaining()) {
        wrapOnce(src);
      }
    } finally {
      unlockWrite();
    }
  }

  private void flush() throws IOException {
    writeLock.lock();
    try {
      rawOut.flush();
    } finally {
      unlockWrite();
    }
  }

  /**
   * Send close_notify if no writer is busy, then close the socket streams.
   * Never waits for a writer: one may be stuck on a full socket, and
   * closing the socket is what releases it.
   */
  @Override
  public void close() {
    if (!closed.compareAndSet(false, true)) {
      return;
    }
    synchronized (engineLock) {
      engine.closeOutbound();
    }
    if (writeLock.tryLock()) {
      try {
        flushHandshake();
      } catch (IOException e) {
        LOG.debug("Unable to send TLS close_notify to {}", peer, e);
      } finally {
        writeLock.unlock();
      }
    }
    org.apache.hadoop.io.IOUtils.cleanupWithLogger(LOG, rawOut, rawIn);
  }

  private final class TlsInputStream extends InputStream {
    @Override
    public int read() throws IOException {
      byte[] b = new byte[1];
      int n = TlsStreams.this.read(b, 0, 1);
      return n < 0 ? -1 : b[0] & 0xff;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
      return TlsStreams.this.read(b, off, len);
    }

    @Override
    public int available() {
      synchronized (readLock) {
        return appIn.remaining();
      }
    }

    @Override
    public void close() {
      TlsStreams.this.close();
    }
  }

  private final class TlsOutputStream extends OutputStream {
    @Override
    public void write(int b) throws IOException {
      TlsStreams.this.write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      TlsStreams.this.write(b, off, len);
    }

    @Override
    public void flush() throws IOException {
      TlsStreams.this.flush();
    }

    @Override
    public void close() {
      TlsStreams.this.close();
    }
  }
}
