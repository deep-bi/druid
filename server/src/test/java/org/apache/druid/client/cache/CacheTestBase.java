/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.apache.druid.client.cache;

import org.apache.druid.client.CacheUtil;
import org.apache.druid.client.cache.Cache.NamedKey;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.Random;

public abstract class CacheTestBase<T extends Cache>
{
  T cache;

  @Test
  public void testKeyContainingNegativeBytes()
  {
    byte[] value = new byte[] {1, 0, -10, -55, 111};
    NamedKey key = CacheUtil.computeResultLevelCacheKey(new byte[] {1, 0, -10, 0});
    cache.put(key, value);
    Assertions.assertArrayEquals(value, cache.get(key));
  }

  @Test
  public void testEmptyValue()
  {
    final byte[] value = new byte[0];
    final NamedKey key = new NamedKey("empty", new byte[]{1, 2, 3});
    cache.put(key, value);
    Assertions.assertArrayEquals(value, cache.get(key));
  }

  @Test
  public void testLargeCompressibleValue()
  {
    // The first half compresses well, the second half doesn't
    final byte[] value = new byte[100_000];
    new Random(0).nextBytes(value);
    for (int i = 0; i < value.length / 2; i++) {
      value[i] = (byte) (i % 50);
    }
    final NamedKey key = new NamedKey("large", new byte[]{1, 2, 3});
    cache.put(key, value);
    Assertions.assertArrayEquals(value, cache.get(key));
  }
}
