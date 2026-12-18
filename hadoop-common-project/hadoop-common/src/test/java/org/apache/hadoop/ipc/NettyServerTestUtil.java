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

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.CommonConfigurationKeys;
import org.apache.hadoop.io.Writable;

/**
 * Runs an existing IPC test suite against the PROTOTYPE Netty listener
 * (HADOOP-15977). A *WithNettyServer subclass calls {@link #enable()} from
 * a static initializer. That adds ipc-server-netty.xml as a default
 * resource, so every Configuration in the JVM, including those the tests
 * create internally, turns the Netty listener on. Surefire runs each test
 * class in its own JVM (reuseForks=false), so this does not leak into other
 * test classes.
 */
public final class NettyServerTestUtil {
  private NettyServerTestUtil() {
  }

  public static void enable() {
    Configuration.addDefaultResource("ipc-server-netty.xml");
    // before any Netty buffer is created; the subclass's
    // @ExtendWith(NettyLeakCheck.class) then checks for leaks
    NettyLeakCheck.install();
  }

  /** Check that a server built from a default Configuration uses Netty. */
  public static void assertNettyListenerUsed() throws IOException {
    Configuration conf = new Configuration();
    assertTrue(conf.getBoolean(
        CommonConfigurationKeys.IPC_SERVER_NETTY_ENABLED_KEY, false),
        "ipc.server.netty.enabled should be on in this JVM");
    Server server = new Server("localhost", 0, RpcWritable.Buffer.class, 1,
        conf) {
      @Override
      public Writable call(RPC.RpcKind rpcKind, String protocol,
          Writable param, long receiveTime) {
        return param;
      }
    };
    try {
      server.start();
      String acceptor = "IPC Server netty acceptor on port " + server.getPort();
      boolean found = false;
      for (Thread t : Thread.getAllStackTraces().keySet()) {
        found |= t.getName().startsWith(acceptor);
      }
      assertTrue(found, "expected a Netty acceptor thread for the server");
    } finally {
      server.stop();
    }
  }
}
