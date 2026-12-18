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
package org.apache.hadoop.hdfs;

import static org.apache.hadoop.fs.CommonConfigurationKeys.IPC_CLIENT_CONNECT_MAX_RETRIES_ON_SASL_KEY;
import static org.apache.hadoop.fs.CommonConfigurationKeysPublic.HADOOP_RPC_PROTECTION;
import static org.apache.hadoop.fs.CommonConfigurationKeysPublic.IPC_CLIENT_CONNECT_MAX_RETRIES_KEY;
import static org.apache.hadoop.hdfs.DFSConfigKeys.DFS_NAMENODE_RPC_ADDRESS_AUXILIARY_KEY;
import static org.apache.hadoop.hdfs.DFSConfigKeys.DFS_NAMENODE_SEND_QOP_ENABLED;
import static org.apache.hadoop.hdfs.DFSConfigKeys.DFS_NAMENODE_SERVICE_RPC_ADDRESS_KEY;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.util.Random;

import org.apache.hadoop.fs.CommonConfigurationKeys;
import org.apache.hadoop.fs.FSDataInputStream;
import org.apache.hadoop.fs.FSDataOutputStream;
import org.apache.hadoop.fs.FileSystem;
import org.apache.hadoop.fs.Path;
import org.apache.hadoop.hdfs.protocol.datatransfer.sasl.SaslDataTransferTestCase;
import org.apache.hadoop.hdfs.security.token.block.BlockTokenIdentifier;
import org.apache.hadoop.hdfs.server.datanode.DataNode;
import org.apache.hadoop.io.DataInputBuffer;
import org.apache.hadoop.io.IOUtils;
import org.apache.hadoop.net.ServerSocketUtil;
import org.apache.hadoop.security.token.Token;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A NameNode with a TLS auxiliary RPC port (PROTOTYPE, HADOOP-15977), in a
 * Kerberos cluster with hadoop.rpc.protection and data transfer protection
 * both set to privacy. This is the rollout shape: the NameNode's main and
 * service ports and the DataNodes are unchanged and have no TLS, and
 * clients are pointed at the TLS port with ipc.client.tls.ports, so they
 * use TLS for it and nothing else.
 */
public class TestNameNodeRpcTls extends SaslDataTransferTestCase {
  private static final int BLOCK_SIZE = 4096;
  private static final int NUM_BLOCKS = 3;

  private HdfsConfiguration conf;
  private MiniDFSCluster cluster;
  private int tlsPort;
  private URI tlsUri;

  @BeforeEach
  public void setup() throws Exception {
    conf = createSecureConfig("privacy");
    conf.set(HADOOP_RPC_PROTECTION, "privacy");
    int[] ports = ServerSocketUtil.getPorts(2);
    tlsPort = ports[0];
    conf.set(DFS_NAMENODE_RPC_ADDRESS_AUXILIARY_KEY, String.valueOf(tlsPort));
    // DataNodes must not be given the auxiliary port; see
    // TestMultipleNNPortQOP
    conf.set(DFS_NAMENODE_SERVICE_RPC_ADDRESS_KEY, "localhost:" + ports[1]);
    conf.setBoolean(
        CommonConfigurationKeys.IPC_SERVER_TLS_AUXILIARY_ENABLED_KEY, true);
    // In the configuration of every process in the cluster, as it would be
    // in a shared core-site.xml: only connections to the TLS port use TLS.
    conf.setBoolean(CommonConfigurationKeys.IPC_CLIENT_TLS_ENABLED_KEY, true);
    conf.set(CommonConfigurationKeys.IPC_CLIENT_TLS_PORTS_KEY,
        String.valueOf(tlsPort));
    // the NameNode passes the QOP of an auxiliary port to the DataNodes
    conf.setBoolean(DFS_NAMENODE_SEND_QOP_ENABLED, true);

    cluster = new MiniDFSCluster.Builder(conf).numDataNodes(3).build();
    cluster.waitActive();
    URI main = cluster.getURI();
    // the test certificate is for localhost
    assertEquals("localhost", main.getHost());
    tlsUri = new URI(main.getScheme() + "://" + main.getHost() + ":" + tlsPort);
  }

  @AfterEach
  public void shutdown() {
    if (cluster != null) {
      cluster.shutdown();
    }
  }

  private static int countThreadsNamed(String prefix) {
    int n = 0;
    for (Thread t : Thread.getAllStackTraces().keySet()) {
      if (t.isAlive() && t.getName().startsWith(prefix)) {
        n++;
      }
    }
    return n;
  }

  private static byte[] randomBytes(int length) {
    byte[] data = new byte[length];
    new Random(length).nextBytes(data);
    return data;
  }

  /** Write a file across the whole pipeline and read it back. */
  private static void writeAndRead(FileSystem fs, Path path)
      throws IOException {
    byte[] data = randomBytes(NUM_BLOCKS * BLOCK_SIZE);
    try (FSDataOutputStream out =
        fs.create(path, false, 4096, (short) 3, BLOCK_SIZE)) {
      out.write(data);
    }
    assertEquals(data.length, fs.getFileStatus(path).getLen());
    assertEquals(NUM_BLOCKS,
        fs.getFileBlockLocations(path, 0, data.length).length);
    byte[] read = new byte[data.length];
    try (FSDataInputStream in = fs.open(path)) {
      IOUtils.readFully(in, read, 0, read.length);
    }
    assertArrayEquals(data, read);
  }

  private static byte[] handshakeSecret(FSDataOutputStream out)
      throws IOException {
    Token<BlockTokenIdentifier> token = DFSTestUtil.getBlockToken(out);
    byte[] tokenBytes = token.getIdentifier();
    DataInputBuffer dib = new DataInputBuffer();
    dib.reset(tokenBytes, tokenBytes.length);
    BlockTokenIdentifier blockToken = new BlockTokenIdentifier();
    blockToken.readFields(dib);
    return blockToken.getHandshakeMsg();
  }

  /**
   * A client reaches the NameNode through the TLS port, served by Netty,
   * and the DataNodes without TLS, for data transfer and for RPC.
   */
  @Test
  public void testClientOfTlsPort() throws Exception {
    try (FileSystem fs = FileSystem.newInstance(tlsUri, conf)) {
      writeAndRead(fs, new Path("/tls"));
      assertEquals(1, fs.listStatus(new Path("/")).length);
      assertTrue(countThreadsNamed(
          "IPC Server netty reader on port " + tlsPort) > 0,
          "the TLS port should be served by Netty");

      // Reading a file that is being written asks a DataNode for the
      // length of the last block, by RPC to a port that has no TLS.
      Path open = new Path("/open");
      byte[] data = randomBytes(BLOCK_SIZE / 2);
      try (FSDataOutputStream out =
          fs.create(open, false, 4096, (short) 3, BLOCK_SIZE)) {
        out.write(data);
        out.hflush();
        byte[] read = new byte[data.length];
        try (FSDataInputStream in = fs.open(open)) {
          IOUtils.readFully(in, read, 0, read.length);
        }
        assertArrayEquals(data, read);
      }
      assertTrue(fs.delete(open, false));
    }
  }

  /**
   * hadoop.rpc.protection is privacy, but on the TLS port SASL only
   * authenticates, as TLS protects the connection. That must not weaken
   * data transfer, which has no TLS: with dfs.namenode.send.qop.enabled
   * the NameNode gives DataNodes the QOP of an auxiliary port to use in
   * place of their own. For a TLS port it gives none, so the block token
   * has no QOP and the DataNodes keep the privacy they are configured for.
   */
  @Test
  public void testDataTransferKeepsItsProtection() throws Exception {
    try (FileSystem fs = FileSystem.newInstance(tlsUri, conf)) {
      try (FSDataOutputStream out = fs.create(new Path("/token"), false,
          4096, (short) 3, BLOCK_SIZE)) {
        out.write(0);
        out.hflush();
        byte[] secret = handshakeSecret(out);
        assertTrue(secret == null || secret.length == 0,
            "a block token from the TLS port should carry no QOP");
      }
      writeAndRead(fs, new Path("/protected"));
      for (DataNode dn : cluster.getDataNodes()) {
        assertEquals("auth-conf", dn.getSaslServer().getNegotiatedQOP());
      }
    }
  }

  /** The main port is unchanged: no TLS, on the NIO listener. */
  @Test
  public void testMainPortWithoutTls() throws Exception {
    URI main = cluster.getURI();
    try (FileSystem fs = FileSystem.newInstance(main, conf)) {
      writeAndRead(fs, new Path("/main"));
    }
    assertEquals(0, countThreadsNamed(
        "IPC Server netty reader on port " + main.getPort()));
    // and a client told to use TLS for the main port cannot connect
    HdfsConfiguration tlsToMain = new HdfsConfiguration(conf);
    tlsToMain.unset(CommonConfigurationKeys.IPC_CLIENT_TLS_PORTS_KEY);
    tlsToMain.setInt(IPC_CLIENT_CONNECT_MAX_RETRIES_KEY, 0);
    tlsToMain.setInt(IPC_CLIENT_CONNECT_MAX_RETRIES_ON_SASL_KEY, 0);
    try (FileSystem fs = FileSystem.newInstance(main, tlsToMain)) {
      assertThrows(IOException.class,
          () -> fs.getFileStatus(new Path("/main")));
    }
  }

  /** The TLS port accepts nothing but TLS. */
  @Test
  public void testTlsPortRejectsPlaintext() throws Exception {
    HdfsConfiguration plaintext = new HdfsConfiguration(conf);
    plaintext.setBoolean(CommonConfigurationKeys.IPC_CLIENT_TLS_ENABLED_KEY,
        false);
    plaintext.setInt(IPC_CLIENT_CONNECT_MAX_RETRIES_KEY, 0);
    plaintext.setInt(IPC_CLIENT_CONNECT_MAX_RETRIES_ON_SASL_KEY, 0);
    try (FileSystem fs = FileSystem.newInstance(tlsUri, plaintext)) {
      assertThrows(IOException.class, () -> fs.getFileStatus(new Path("/")));
    }
  }
}
