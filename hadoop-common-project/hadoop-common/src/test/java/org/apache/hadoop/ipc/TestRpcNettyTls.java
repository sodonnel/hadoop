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

import java.io.File;
import java.net.InetSocketAddress;
import java.util.Map;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.CommonConfigurationKeys;
import org.apache.hadoop.fs.FileUtil;
import org.apache.hadoop.security.ssl.KeyStoreTestUtil;
import org.apache.hadoop.security.ssl.SSLFactory;
import org.apache.hadoop.test.GenericTestUtils;
import org.apache.hadoop.thirdparty.protobuf.ServiceException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Runs all of {@link TestRpcNetty} over TLS, plus TLS-specific tests, for
 * the PROTOTYPE (HADOOP-15977). The test certificate is issued to
 * CN=localhost, so clients connect to "localhost" unless a test is checking
 * hostname verification.
 */
public class TestRpcNettyTls extends TestRpcNetty {
  private static final String BASEDIR =
      GenericTestUtils.getTempPath(TestRpcNettyTls.class.getSimpleName());
  private static String keystoresDir;
  private static String sslConfDir;
  // Only the keys that point at the generated ssl-server/ssl-client files.
  private static Configuration sslKeys;

  @BeforeAll
  public static void setupKeystores() throws Exception {
    File base = new File(BASEDIR);
    FileUtil.fullyDelete(base);
    base.mkdirs();
    keystoresDir = base.getAbsolutePath();
    sslConfDir = KeyStoreTestUtil.getClasspathDir(TestRpcNettyTls.class);
    sslKeys = new Configuration(false);
    KeyStoreTestUtil.setupSSLConfig(keystoresDir, sslConfDir, sslKeys, false);
  }

  @AfterAll
  public static void cleanupKeystores() throws Exception {
    FileUtil.fullyDelete(new File(BASEDIR));
    KeyStoreTestUtil.cleanupSSLConfig(keystoresDir, sslConfDir);
  }

  @Override
  protected Configuration newConf() {
    return newConf(true, true);
  }

  /** Configuration for both sides: TLS on or off for each. */
  private Configuration newConf(boolean serverTls, boolean clientTls) {
    Configuration c = super.newConf();
    for (Map.Entry<String, String> e : sslKeys) {
      c.set(e.getKey(), e.getValue());
    }
    // Hadoop's default is TLSv1.2 only.
    c.set(SSLFactory.SSL_ENABLED_PROTOCOLS_KEY, "TLSv1.3,TLSv1.2");
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_TLS_ENABLED_KEY,
        serverTls);
    c.setBoolean(CommonConfigurationKeys.IPC_CLIENT_TLS_ENABLED_KEY,
        clientTls);
    return c;
  }

  /** TLS needs the Netty listener, so it is used even with the switch off. */
  @Override
  @Test
  public void testSwitchOffUsesNioListener() throws Exception {
    Configuration c = newConf();
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, false);
    Server server = setupTestServer(c, 1);
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), c);
      assertEcho(proxy, "TLS forces Netty");
      assertTrue(countThreadsNamed("IPC Server netty reader") > 0);
    } finally {
      stop(server, proxy);
    }
  }

  @Test
  public void testPlaintextClientRejectedByTlsServer() throws Exception {
    Server server = setupTestServer(newConf(true, false), 1);
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), newConf(false, false));
      final TestRpcService p = proxy;
      assertThrows(ServiceException.class,
          () -> p.ping(null, newEmptyRequest()));
    } finally {
      stop(server, proxy);
    }
  }

  @Test
  public void testTlsClientFailsAgainstPlaintextServer() throws Exception {
    Server server = setupTestServer(newConf(false, false), 1);
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), newConf(false, true));
      final TestRpcService p = proxy;
      assertThrows(ServiceException.class,
          () -> p.ping(null, newEmptyRequest()));
    } finally {
      stop(server, proxy);
    }
  }

  /** The certificate names localhost only, so 127.0.0.1 must not match. */
  @Test
  public void testHostnameVerification() throws Exception {
    Configuration c = newConf();
    Server server = setupTestServer(c, 1);
    TestRpcService proxy = null;
    TestRpcService unverified = null;
    try {
      InetSocketAddress byIp = new InetSocketAddress("127.0.0.1",
          server.getPort());
      proxy = getClient(byIp, c);
      final TestRpcService p = proxy;
      assertThrows(ServiceException.class,
          () -> p.ping(null, newEmptyRequest()));

      Configuration noVerify = new Configuration(c);
      noVerify.setBoolean(
          CommonConfigurationKeys.IPC_CLIENT_TLS_HOSTNAME_VERIFICATION_KEY,
          false);
      unverified = getClient(byIp, noVerify);
      unverified.ping(null, newEmptyRequest());
    } finally {
      stop(server, proxy, unverified);
    }
  }

  /** Threads doing TLS handshake tasks for a server given the setting. */
  private int handshakeThreads(Integer setting) throws Exception {
    Configuration c = newConf();
    if (setting != null) {
      c.setInt(CommonConfigurationKeys.IPC_SERVER_TLS_HANDSHAKE_THREADS_KEY,
          setting);
    }
    Server server = setupTestServer(c, 1);
    TestRpcService proxy = null;
    try {
      proxy = getClient(localhost(server.getPort()), c);
      assertEcho(proxy, "handshake");
      return countThreadsNamed(
          "IPC Server netty handshake on port " + server.getPort() + "-");
    } finally {
      stop(server, proxy);
    }
  }

  /**
   * The slow steps of a TLS handshake run on their own threads, not on
   * the event loops, unless ipc.server.tls.handshake.threads is 0.
   */
  @Test
  public void testHandshakeThreads() throws Exception {
    assertTrue(handshakeThreads(null) > 0);
    assertEquals(1, handshakeThreads(1));
    assertEquals(0, handshakeThreads(0));
    Configuration c = newConf();
    c.setInt(CommonConfigurationKeys.IPC_SERVER_TLS_HANDSHAKE_THREADS_KEY, -1);
    IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
        () -> newServerBuilder(c).build());
    assertTrue(e.getMessage().contains(
        CommonConfigurationKeys.IPC_SERVER_TLS_HANDSHAKE_THREADS_KEY),
        e.getMessage());
  }

  /**
   * ipc.client.tls.ports: one client configuration uses TLS for the ports
   * listed and plaintext for every other, so a client can reach a service
   * with a TLS port and services without one.
   */
  @Test
  public void testClientTlsOnlyForConfiguredPorts() throws Exception {
    Server tlsServer = setupTestServer(newConf(true, false), 1);
    Server plainServer = setupTestServer(newConf(false, false), 1);
    TestRpcService tls = null;
    TestRpcService plain = null;
    TestRpcService wrong = null;
    try {
      Configuration c = newConf(false, true);
      c.set(CommonConfigurationKeys.IPC_CLIENT_TLS_PORTS_KEY,
          "1, " + tlsServer.getPort());
      tls = getClient(localhost(tlsServer.getPort()), c);
      plain = getClient(localhost(plainServer.getPort()), c);
      assertEcho(tls, "TLS for a listed port");
      assertEcho(plain, "plaintext for any other port");

      // with the TLS port not listed, the client does not use TLS for it
      Configuration other = newConf(false, true);
      other.set(CommonConfigurationKeys.IPC_CLIENT_TLS_PORTS_KEY, "1");
      final TestRpcService w =
          getClient(localhost(tlsServer.getPort()), other);
      wrong = w;
      assertThrows(ServiceException.class,
          () -> w.echo(null, newEchoRequest("plaintext to a TLS port")));
    } finally {
      stop(tlsServer, tls, wrong);
      stop(plainServer, plain);
    }
  }

  @Test
  public void testClientTlsPortsMustBeNumbers() throws Exception {
    Configuration c = newConf(false, true);
    c.set(CommonConfigurationKeys.IPC_CLIENT_TLS_PORTS_KEY, "8020,namenode");
    IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
        () -> getClient(localhost(1), c));
    assertTrue(e.getMessage().contains(
        CommonConfigurationKeys.IPC_CLIENT_TLS_PORTS_KEY), e.getMessage());
  }

  /**
   * Rollout shape: the main port stays on the unchanged NIO listener in
   * plaintext, and an auxiliary port serves TLS through Netty.
   */
  @Test
  public void testTlsAuxiliaryPortBesideNioMainPort() throws Exception {
    Configuration c = newConf(false, false);
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, false);
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_TLS_AUXILIARY_ENABLED_KEY,
        true);
    RPC.Server server = newServerBuilder(c).setNumHandlers(2).build();
    server.addAuxiliaryListener(0);
    server.start();
    TestRpcService plain = null;
    TestRpcService tls = null;
    try {
      int auxPort =
          server.getAuxiliaryListenerAddresses().iterator().next().getPort();
      plain = getClient(localhost(server.getPort()), newConf(false, false));
      tls = getClient(localhost(auxPort), newConf(false, true));
      assertEcho(plain, "plaintext NIO port");
      assertEcho(tls, "TLS Netty port");
      assertTrue(countThreadsNamed("Socket Reader #") > 0);
      assertTrue(countThreadsNamed("IPC Server netty reader") > 0);
    } finally {
      stop(server, plain, tls);
    }
  }
}
