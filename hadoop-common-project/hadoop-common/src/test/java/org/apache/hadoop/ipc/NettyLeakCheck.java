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

import java.lang.reflect.Field;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import io.netty.buffer.ByteBufAllocator;
import io.netty.util.ResourceLeakDetector;
import io.netty.util.ResourceLeakDetectorFactory;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

/**
 * Fails a test class that leaks Netty reference-counted buffers
 * (PROTOTYPE, HADOOP-15977). A buffer the RPC server never releases is
 * pooled direct memory that is never returned.
 * <p>
 * {@link #install()} turns on PARANOID leak detection, which tracks every
 * buffer, and records each leak report. It must run before Netty creates
 * its buffer leak detector (when the buffer classes are first loaded), so
 * call it from the test class's static initializer; TestRpcNetty and
 * {@link NettyServerTestUtil#enable()} do. Surefire runs each test class in
 * its own JVM (reuseForks=false).
 * <p>
 * Netty only finds a leak after the leaked buffer has been garbage
 * collected, when a later allocation polls its queue. So after all of a
 * class's tests this extension forces collection and allocates, then fails
 * if anything was reported. Use it with {@code @ExtendWith}.
 */
public final class NettyLeakCheck implements AfterAllCallback {
  private static final List<String> LEAKS = new CopyOnWriteArrayList<>();
  private static volatile boolean installed;

  /** Record leak reports from every Netty leak detector in this JVM. */
  public static synchronized void install() {
    if (installed) {
      return;
    }
    ResourceLeakDetector.setLevel(ResourceLeakDetector.Level.PARANOID);
    ResourceLeakDetectorFactory.setResourceLeakDetectorFactory(
        new ResourceLeakDetectorFactory() {
          @Override
          public <T> ResourceLeakDetector<T> newResourceLeakDetector(
              Class<T> resource, int samplingInterval, long maxActive) {
            return new RecordingDetector<>(resource, samplingInterval);
          }
        });
    installed = true;
  }

  private static final class RecordingDetector<T>
      extends ResourceLeakDetector<T> {
    RecordingDetector(Class<T> resource, int samplingInterval) {
      super(resource, samplingInterval);
    }

    @Override
    protected boolean needReport() {
      return true;  // whatever the log level
    }

    @Override
    protected void reportTracedLeak(String resourceType, String records) {
      LEAKS.add(resourceType + records);
      super.reportTracedLeak(resourceType, records);
    }

    @Override
    protected void reportUntracedLeak(String resourceType) {
      LEAKS.add(resourceType);
      super.reportUntracedLeak(resourceType);
    }
  }

  /** Collect leaked buffers and fail if any were reported. */
  public static void assertNoLeaks() throws Exception {
    assertTrue(installed, "NettyLeakCheck.install() was not called");
    // Netty's buffer classes take their detector from the factory once,
    // when they load; check that this was after install().
    Field detector = Class.forName("io.netty.buffer.AbstractByteBuf")
        .getDeclaredField("leakDetector");
    detector.setAccessible(true);
    assertTrue(detector.get(null) instanceof RecordingDetector,
        "Netty buffers were created before NettyLeakCheck.install()");
    for (int i = 0; i < 5; i++) {
      System.gc();
      Thread.sleep(50);
      // each tracked allocation makes the detector report collected leaks
      for (int j = 0; j < 20; j++) {
        ByteBufAllocator.DEFAULT.buffer(1).release();
        ByteBufAllocator.DEFAULT.directBuffer(1).release();
      }
    }
    assertTrue(LEAKS.isEmpty(), LEAKS.size() + " Netty buffer leak(s): "
        + LEAKS);
  }

  @Override
  public void afterAll(ExtensionContext context) throws Exception {
    assertNoLeaks();
  }
}
