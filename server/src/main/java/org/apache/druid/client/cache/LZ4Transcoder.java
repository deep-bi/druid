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

import net.jpountz.lz4.LZ4Compressor;
import net.jpountz.lz4.LZ4Factory;
import net.jpountz.lz4.LZ4SafeDecompressor;
import net.spy.memcached.transcoders.SerializingTranscoder;
import org.apache.druid.java.util.common.ISE;

import java.nio.ByteBuffer;

public class LZ4Transcoder extends SerializingTranscoder
{
  /**
   * LZ4 can't compress data by more than this factor, because no byte of a block stands for more than 255 bytes.
   */
  private static final long MAX_COMPRESSION_RATIO = 255;

  private final LZ4Factory lz4Factory = LZ4Factory.fastestInstance();

  public LZ4Transcoder()
  {
    super();
  }

  public LZ4Transcoder(int max)
  {
    super(max);
  }

  @Override
  protected byte[] compress(byte[] in)
  {
    if (in == null) {
      throw new NullPointerException("Can't compress null");
    }

    LZ4Compressor compressor = lz4Factory.fastCompressor();

    byte[] out = new byte[compressor.maxCompressedLength(in.length)];
    int compressedLength = compressor.compress(in, 0, in.length, out, 0);

    getLogger().debug("Compressed %d bytes to %d", in.length, compressedLength);

    return ByteBuffer.allocate(Integer.BYTES + compressedLength)
                     .putInt(in.length)
                     .put(out, 0, compressedLength)
                     .array();
  }

  @Override
  protected byte[] decompress(byte[] in)
  {
    byte[] out = null;
    if (in != null) {
      LZ4SafeDecompressor decompressor = lz4Factory.safeDecompressor();

      final int size = ByteBuffer.wrap(in).getInt();
      final int compressedSize = in.length - Integer.BYTES;
      // Entries come from outside, so check the size before allocating memory for it
      if (size < 0 || size > compressedSize * MAX_COMPRESSION_RATIO) {
        throw new ISE("Length [%d] of a cached value is not possible for [%d] compressed bytes", size, compressedSize);
      }

      out = new byte[size];
      final int actualSize = decompressor.decompress(in, Integer.BYTES, compressedSize, out, 0, out.length);
      if (actualSize != size) {
        throw new ISE("Expected a cached value of [%d] bytes, but got [%d]", size, actualSize);
      }
    }
    return out == null ? null : out;
  }
}
