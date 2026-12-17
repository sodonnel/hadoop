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

import java.security.Security;

import org.junit.jupiter.api.Disabled;

/**
 * Runs all of {@link TestRpcNettyTls} with TLS 1.3 key limits so low that
 * both sides send KeyUpdate messages every few kilobytes.
 * <p>
 * The JDK reads jdk.tls.keyLimits once, when its TLS cipher classes load,
 * so it is set in a static initializer before any TLS use. Surefire runs
 * each test class in a fresh JVM (reuseForks=false), so this does not leak
 * into other tests.
 * <p>
 * DISABLED: the RPC client's JDK SSLSocket has a KeyUpdate race. The
 * writer's own key update and the reader's reply to update_requested can
 * both send a KeyUpdate yet install the same key, so the server fails with
 * bad_record_mac (seen in testPipelinedCallsOnOneConnection). This is the
 * same client bug found with the tls-channel server prototype; see
 * prototype.md on branch HADOOP-15977-tls-prototype.
 * <p>
 * The SSLSocket deadlock seen with the tls-channel server was not seen
 * here (testLargeResponsesWithSmallSendBuffer passed 6 of 6). Netty's
 * SslHandler keeps reading while its own output is queued, so the client's
 * blocked writer always drains; it buffers that output without a limit.
 */
@Disabled("JDK SSLSocket KeyUpdate key race in the RPC client; see class"
    + " comment")
public class TestRpcNettyTlsKeyUpdate extends TestRpcNettyTls {
  static {
    Security.setProperty("jdk.tls.keyLimits",
        "AES/GCM/NoPadding KeyUpdate 16384, "
            + "ChaCha20-Poly1305 KeyUpdate 16384");
  }
}
