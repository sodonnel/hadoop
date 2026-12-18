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

import static org.apache.hadoop.fs.CommonConfigurationKeysPublic.HADOOP_RPC_PROTECTION;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.lang.reflect.UndeclaredThrowableException;
import java.net.InetSocketAddress;
import java.security.PrivilegedExceptionAction;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.CommonConfigurationKeys;
import org.apache.hadoop.fs.CommonConfigurationKeysPublic;
import org.apache.hadoop.fs.FileUtil;
import org.apache.hadoop.io.Text;
import org.apache.hadoop.ipc.protobuf.TestProtos;
import org.apache.hadoop.ipc.protobuf.TestRpcServiceProtos;
import org.apache.hadoop.security.SaslRpcServer.AuthMethod;
import org.apache.hadoop.security.SecurityUtil;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.hadoop.security.ssl.KeyStoreTestUtil;
import org.apache.hadoop.security.ssl.SSLFactory;
import org.apache.hadoop.security.token.Token;
import org.apache.hadoop.test.GenericTestUtils;
import org.apache.hadoop.thirdparty.protobuf.RpcController;
import org.apache.hadoop.thirdparty.protobuf.ServiceException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * The SASL protection (hadoop.rpc.protection) negotiated on TLS and
 * plaintext connections of the PROTOTYPE Netty listener (HADOOP-15977).
 * TLS already protects a connection, so by default SASL only
 * authenticates on it and the traffic is not encrypted twice. Clients
 * authenticate with a token (DIGEST-MD5).
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
@ExtendWith(NettyLeakCheck.class)
public class TestRpcNettyTlsSaslQop extends TestRpcBase {
  static {
    // before any Netty buffer is created; see NettyLeakCheck
    NettyLeakCheck.install();
  }

  private static final String BASEDIR = GenericTestUtils.getTempPath(
      TestRpcNettyTlsSaslQop.class.getSimpleName());
  private static final String PRIVACY = "privacy";
  private static final String AUTH = "auth";
  private static final String AUTH_CONF = "auth-conf";
  private static String keystoresDir;
  private static String sslConfDir;
  // Only the keys that point at the generated ssl-server/ssl-client files.
  private static Configuration sslKeys;
  private static int users;

  @BeforeAll
  public static void setupKeystores() throws Exception {
    File base = new File(BASEDIR);
    FileUtil.fullyDelete(base);
    base.mkdirs();
    keystoresDir = base.getAbsolutePath();
    sslConfDir =
        KeyStoreTestUtil.getClasspathDir(TestRpcNettyTlsSaslQop.class);
    sslKeys = new Configuration(false);
    KeyStoreTestUtil.setupSSLConfig(keystoresDir, sslConfDir, sslKeys, false);
  }

  @AfterAll
  public static void cleanupKeystores() throws Exception {
    FileUtil.fullyDelete(new File(BASEDIR));
    KeyStoreTestUtil.cleanupSSLConfig(keystoresDir, sslConfDir);
  }

  /** Configuration for one side, with its own hadoop.rpc.protection. */
  private Configuration newConf(boolean tls, String protection) {
    setupConf();
    Configuration c = new Configuration(conf);
    for (Map.Entry<String, String> e : sslKeys) {
      c.set(e.getKey(), e.getValue());
    }
    c.set(SSLFactory.SSL_ENABLED_PROTOCOLS_KEY, "TLSv1.3,TLSv1.2");
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, true);
    c.setBoolean(CommonConfigurationKeys.IPC_SERVER_TLS_ENABLED_KEY, tls);
    c.setBoolean(CommonConfigurationKeys.IPC_CLIENT_TLS_ENABLED_KEY, tls);
    c.set(HADOOP_RPC_PROTECTION, protection);
    c.setInt(CommonConfigurationKeysPublic.IPC_CLIENT_CONNECT_MAX_RETRIES_KEY,
        0);
    return c;
  }

  /**
   * Make a call with a token to a new server.
   * @return the SASL protection the connection negotiated.
   */
  private String negotiatedQop(Configuration serverConf,
      Configuration clientConf) throws Exception {
    TestTokenSecretManager sm = new TestTokenSecretManager();
    final Server server = setupTestServer(serverConf, 1, sm);
    // the test certificate is for localhost
    final InetSocketAddress address =
        new InetSocketAddress("localhost", server.getPort());
    // a new user each time, so that no connection is reused
    UserGroupInformation user =
        UserGroupInformation.createRemoteUser("user" + users++);
    Token<TestTokenIdentifier> token = new Token<>(
        new TestTokenIdentifier(new Text(user.getUserName())), sm);
    SecurityUtil.setTokenService(token, address);
    user.addToken(token);
    try {
      return user.doAs((PrivilegedExceptionAction<String>) () -> {
        TestRpcService proxy = null;
        try {
          proxy = getClient(address, clientConf);
          assertEquals(AuthMethod.TOKEN,
              convert(proxy.getAuthMethod(null, newEmptyRequest())));
          String qop = RPC.getConnectionIdForProxy(proxy).getSaslQop();
          // the server wraps responses exactly when the client expects it
          assertEquals(!AUTH.equals(qop),
              server.getConnections()[0].saslServer != null);
          proxy.ping(null, newEmptyRequest());
          return qop;
        } finally {
          stop(null, proxy);
        }
      });
    } finally {
      server.stop();
    }
  }

  /**
   * Call a server's auxiliary port with a token.
   * @return what Server.getAuxiliaryPortEstablishedQOP() gave the call, as
   * a string.
   */
  private String auxiliaryPortQop(Configuration serverConf,
      Configuration clientConf) throws Exception {
    TestTokenSecretManager sm = new TestTokenSecretManager();
    PBServerImpl impl = new PBServerImpl() {
      @Override
      public TestProtos.EchoResponseProto echo(RpcController unused,
          TestProtos.EchoRequestProto request) {
        return newEchoResponse(
            String.valueOf(Server.getAuxiliaryPortEstablishedQOP()));
      }
    };
    final RPC.Server server = new RPC.Builder(serverConf)
        .setProtocol(TestRpcService.class)
        .setInstance(TestRpcServiceProtos.TestProtobufRpcProto
            .newReflectiveBlockingService(impl))
        .setBindAddress(ADDRESS).setPort(PORT).setNumHandlers(1)
        .setSecretManager(sm).build();
    server.addAuxiliaryListener(0);
    server.start();
    final InetSocketAddress address = new InetSocketAddress("localhost",
        server.getAuxiliaryListenerAddresses().iterator().next().getPort());
    UserGroupInformation user =
        UserGroupInformation.createRemoteUser("user" + users++);
    Token<TestTokenIdentifier> token = new Token<>(
        new TestTokenIdentifier(new Text(user.getUserName())), sm);
    SecurityUtil.setTokenService(token, address);
    user.addToken(token);
    try {
      return user.doAs((PrivilegedExceptionAction<String>) () -> {
        TestRpcService proxy = null;
        try {
          proxy = getClient(address, clientConf);
          return convert(proxy.echo(null, newEchoRequest("qop")));
        } finally {
          stop(null, proxy);
        }
      });
    } finally {
      server.stop();
    }
  }

  /**
   * Server.getAuxiliaryPortEstablishedQOP() is passed on as the protection
   * for connections without TLS (HDFS data transfer, with
   * dfs.namenode.send.qop.enabled). On a TLS port the QOP is
   * authentication only because of TLS, so it must not be reported, or
   * those connections would lose their protection.
   */
  @Test
  public void testAuxiliaryPortQopNotReportedOverTls() throws Exception {
    Configuration tlsAux = newConf(false, PRIVACY);
    tlsAux.setBoolean(
        CommonConfigurationKeys.IPC_SERVER_TLS_AUXILIARY_ENABLED_KEY, true);
    assertEquals("null", auxiliaryPortQop(tlsAux, newConf(true, PRIVACY)));

    // SASL wrap kept on TLS: the QOP is the one configured
    tlsAux.setBoolean(
        CommonConfigurationKeys.IPC_SERVER_TLS_SASL_WRAP_ENABLED_KEY, true);
    assertEquals(AUTH_CONF, auxiliaryPortQop(tlsAux, newConf(true, PRIVACY)));

    // no TLS: reported as before
    assertEquals(AUTH_CONF, auxiliaryPortQop(newConf(false, PRIVACY),
        newConf(false, PRIVACY)));
  }

  /** Over TLS, SASL only authenticates, whatever hadoop.rpc.protection. */
  @Test
  public void testNoSaslWrapOverTls() throws Exception {
    assertEquals(AUTH, negotiatedQop(newConf(true, PRIVACY),
        newConf(true, PRIVACY)));
    assertEquals(AUTH, negotiatedQop(newConf(true, "integrity"),
        newConf(true, "privacy,integrity")));
  }

  /** ipc.server.tls.sasl-wrap.enabled keeps hadoop.rpc.protection on TLS. */
  @Test
  public void testSaslWrapOverTlsWhenEnabled() throws Exception {
    Configuration serverConf = newConf(true, PRIVACY);
    serverConf.setBoolean(
        CommonConfigurationKeys.IPC_SERVER_TLS_SASL_WRAP_ENABLED_KEY, true);
    assertEquals(AUTH_CONF, negotiatedQop(serverConf, newConf(true, PRIVACY)));
  }

  /** Without TLS the Netty listener applies hadoop.rpc.protection. */
  @Test
  public void testSaslWrapKeptWithoutTls() throws Exception {
    assertEquals(AUTH_CONF, negotiatedQop(newConf(false, PRIVACY),
        newConf(false, PRIVACY)));
  }

  /**
   * A client that does not verify the server's certificate cannot rely on
   * TLS for protection, so it does not accept authentication alone unless
   * hadoop.rpc.protection allows it.
   */
  @Test
  public void testUnverifiedTlsClientKeepsItsProtection() throws Exception {
    Configuration clientConf = newConf(true, PRIVACY);
    clientConf.setBoolean(
        CommonConfigurationKeys.IPC_CLIENT_TLS_HOSTNAME_VERIFICATION_KEY,
        false);
    // doAs() wraps the client's ServiceException
    UndeclaredThrowableException e = assertThrows(
        UndeclaredThrowableException.class,
        () -> negotiatedQop(newConf(true, PRIVACY), clientConf));
    assertTrue(e.getCause() instanceof ServiceException,
        String.valueOf(e.getCause()));

    Configuration allowed = newConf(true, "privacy,authentication");
    allowed.setBoolean(
        CommonConfigurationKeys.IPC_CLIENT_TLS_HOSTNAME_VERIFICATION_KEY,
        false);
    assertEquals(AUTH, negotiatedQop(newConf(true, PRIVACY), allowed));
  }
}
