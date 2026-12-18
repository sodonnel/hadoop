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

/**
 * Runs all of {@link TestRpcNettyTls} with TLS 1.3 key limits so low that
 * both sides send KeyUpdate messages every few kilobytes.
 * <p>
 * The JDK reads jdk.tls.keyLimits once, when its TLS cipher classes load,
 * so it is set in a static initializer before any TLS use. Surefire runs
 * each test class in a fresh JVM (reuseForks=false), so this does not leak
 * into other tests.
 * <p>
 * This was disabled while the RPC client used the JDK SSLSocket, which has
 * a KeyUpdate race: the writer's own key update and the reader's reply to
 * update_requested could both send a KeyUpdate yet install the same key,
 * so the server failed with bad_record_mac (seen in
 * testPipelinedCallsOnOneConnection, 2 of 2 runs). The client now uses
 * {@link TlsStreams} over an SSLEngine, where all output is produced in
 * serialized wrap() calls, and its reader never waits for a blocked
 * writer, so SSLSocket's KeyUpdate deadlock cannot happen either.
 */
public class TestRpcNettyTlsKeyUpdate extends TestRpcNettyTls {
  static {
    Security.setProperty("jdk.tls.keyLimits",
        "AES/GCM/NoPadding KeyUpdate 16384, "
            + "ChaCha20-Poly1305 KeyUpdate 16384");
  }
}
