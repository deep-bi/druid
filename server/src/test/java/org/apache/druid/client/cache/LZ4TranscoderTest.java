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

import net.jpountz.lz4.LZ4Exception;
import org.apache.druid.java.util.common.ISE;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Random;

public class LZ4TranscoderTest
{
  private final LZ4Transcoder transcoder = new LZ4Transcoder();

  @Test
  public void testRoundTrip()
  {
    assertRoundTrip(new byte[0]);
    assertRoundTrip(new byte[]{1});
    assertRoundTrip(makeCompressibleValue());

    final byte[] incompressible = new byte[100_000];
    new Random(0).nextBytes(incompressible);
    assertRoundTrip(incompressible);
  }

  @Test
  public void testRoundTripWithHighestCompressionRatio()
  {
    // LZ4 shrinks this almost 255 times, which is close to the limit that decompress() accepts
    assertRoundTrip(new byte[10_000_000]);
  }

  @Test
  public void testStoredFormat()
  {
    // Length of the value, then an LZ4 block that consists of a token for five literals and the literals
    final byte[] entry = {0, 0, 0, 5, 0x50, 1, 2, 3, 4, 5};
    final byte[] value = {1, 2, 3, 4, 5};
    Assertions.assertArrayEquals(entry, transcoder.compress(value));
    Assertions.assertArrayEquals(value, transcoder.decompress(entry));
  }

  @Test
  public void testLengthHeaderTooLarge()
  {
    final byte[] value = makeCompressibleValue();
    final byte[] entry = compressWithLengthHeader(value, value.length + 1);
    final ISE e = Assertions.assertThrows(ISE.class, () -> transcoder.decompress(entry));
    Assertions.assertEquals("Expected a cached value of [100001] bytes, but got [100000]", e.getMessage());
  }

  @Test
  public void testLengthHeaderTooSmall()
  {
    final byte[] value = makeCompressibleValue();
    final byte[] entry = compressWithLengthHeader(value, value.length - 1);
    Assertions.assertThrows(LZ4Exception.class, () -> transcoder.decompress(entry));
  }

  @Test
  public void testImpossibleLengthHeader()
  {
    for (final int length : new int[]{-1, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
      final byte[] entry = compressWithLengthHeader(new byte[]{1, 2, 3, 4, 5}, length);
      final ISE e = Assertions.assertThrows(ISE.class, () -> transcoder.decompress(entry));
      Assertions.assertEquals(
          "Length [" + length + "] of a cached value is not possible for [6] compressed bytes",
          e.getMessage()
      );
    }
  }

  private void assertRoundTrip(final byte[] value)
  {
    Assertions.assertArrayEquals(value, transcoder.decompress(transcoder.compress(value)));
  }

  private byte[] compressWithLengthHeader(final byte[] value, final int length)
  {
    final byte[] entry = transcoder.compress(value);
    ByteBuffer.wrap(entry).putInt(length);
    return entry;
  }

  private static byte[] makeCompressibleValue()
  {
    final byte[] value = new byte[100_000];
    for (int i = 0; i < value.length; i++) {
      value[i] = (byte) (i % 50);
    }
    return value;
  }
}
