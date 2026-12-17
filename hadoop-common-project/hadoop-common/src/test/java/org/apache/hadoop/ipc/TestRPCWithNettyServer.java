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

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

/**
 * Runs all of {@link TestRPC} with the PROTOTYPE Netty server listener
 * (ipc.server.netty.enabled=true); see {@link NettyServerTestUtil}.
 */
public class TestRPCWithNettyServer extends TestRPC {
  static {
    NettyServerTestUtil.enable();
  }

  @Test
  public void testNettyListenerUsed() throws Exception {
    NettyServerTestUtil.assertNettyListenerUsed();
  }

  /** Counts the NIO Reader threads by class name; Netty has none. */
  @Override
  @Test
  @Disabled("NIO listener internals: Reader thread class")
  public void testStopsAllThreads() {
  }

  /** Expects this.getClass() to be TestRPC; unrelated to the listener. */
  @Override
  @Test
  @Disabled("asserts the test class's own name")
  public void testServerNameFromClass() {
  }
}
