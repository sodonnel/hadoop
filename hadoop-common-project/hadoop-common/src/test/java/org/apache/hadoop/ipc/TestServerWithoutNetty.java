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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.URL;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.io.Writable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The Netty listener is optional (PROTOTYPE, HADOOP-15977), so an RPC
 * server that uses only the NIO listener must not need Netty: the shaded
 * hadoop-client-runtime excludes io.netty, and other projects (Tez, Ratis)
 * run Hadoop RPC servers. A static Netty field in Server once broke this
 * with NoClassDefFoundError: io/netty/util/AttributeKey.
 */
public class TestServerWithoutNetty {

  /**
   * Loads classes from the test classpath in isolation, refusing every
   * io.netty class, as if the Netty jars were absent. JDK classes come from
   * the platform class loader.
   */
  private static final class NoNettyClassLoader extends ClassLoader {
    private final ClassLoader source = TestServerWithoutNetty.class
        .getClassLoader();
    private final List<String> refused = new CopyOnWriteArrayList<>();

    NoNettyClassLoader() {
      super(ClassLoader.getPlatformClassLoader());
    }

    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
      if (name.startsWith("io.netty.")) {
        refused.add(name);
        throw new ClassNotFoundException(name + " (Netty hidden by test)");
      }
      String path = name.replace('.', '/') + ".class";
      try (InputStream in = source.getResourceAsStream(path)) {
        if (in == null) {
          throw new ClassNotFoundException(name);
        }
        byte[] bytes = in.readAllBytes();
        return defineClass(name, bytes, 0, bytes.length);
      } catch (IOException e) {
        throw new ClassNotFoundException(name, e);
      }
    }

    @Override
    protected URL findResource(String name) {
      return source.getResource(name);
    }

    @Override
    protected Enumeration<URL> findResources(String name) throws IOException {
      return source.getResources(name);
    }
  }

  /** Run inside the isolated class loader: start, use and stop a server. */
  public static final class StartNioServer implements Callable<String> {
    @Override
    public String call() throws Exception {
      Configuration conf = new Configuration();
      Server server = new Server("localhost", 0, RpcWritable.Buffer.class, 1,
          conf) {
        @Override
        public Writable call(RPC.RpcKind rpcKind, String protocol,
            Writable param, long receiveTime) {
          return param;
        }
      };
      server.start();
      try (Socket s = new Socket("localhost", server.getPort())) {
        long deadline = System.currentTimeMillis() + 10000;
        while (server.getNumOpenConnections() != 1
            && System.currentTimeMillis() < deadline) {
          Thread.sleep(20);
        }
        return "open connections: " + server.getNumOpenConnections();
      } finally {
        server.stop();
      }
    }
  }

  @Test
  @Timeout(60)
  public void testNioServerRunsWithoutNetty() throws Exception {
    NoNettyClassLoader loader = new NoNettyClassLoader();
    Thread current = Thread.currentThread();
    ClassLoader saved = current.getContextClassLoader();
    // Configuration and others load classes by name through this loader
    current.setContextClassLoader(loader);
    try {
      Class<?> server = Class.forName(Server.class.getName(), true, loader);
      assertEquals(loader, server.getClassLoader());
      Callable<?> task = (Callable<?>) Class.forName(
          StartNioServer.class.getName(), true, loader)
          .getDeclaredConstructor().newInstance();
      assertEquals("open connections: 1", task.call());
    } finally {
      current.setContextClassLoader(saved);
    }
    assertTrue(loader.refused.isEmpty(),
        "Netty classes were needed: " + loader.refused);
  }
}
