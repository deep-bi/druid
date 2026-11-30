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

package org.apache.druid.query.groupby;

import com.google.common.base.Suppliers;
import com.google.common.base.Throwables;
import org.apache.druid.collections.CloseableDefaultBlockingPool;
import org.apache.druid.java.util.common.HumanReadableBytes;
import org.apache.druid.java.util.common.StringUtils;
import org.apache.druid.java.util.common.concurrent.Execs;
import org.apache.druid.java.util.common.granularity.Granularities;
import org.apache.druid.java.util.common.guava.Sequences;
import org.apache.druid.java.util.common.guava.Yielder;
import org.apache.druid.java.util.common.guava.Yielders;
import org.apache.druid.query.DruidProcessingConfig;
import org.apache.druid.query.ForwardingQueryProcessingPool;
import org.apache.druid.query.QueryContexts;
import org.apache.druid.query.QueryPlus;
import org.apache.druid.query.QueryRunner;
import org.apache.druid.query.QueryRunnerTestHelper;
import org.apache.druid.query.aggregation.CountAggregatorFactory;
import org.apache.druid.query.context.ResponseContext;
import org.apache.druid.query.dimension.DefaultDimensionSpec;
import org.apache.druid.query.groupby.having.HavingSpec;
import org.apache.druid.segment.TestHelper;
import org.apache.druid.testing.InitializedNullHandlingTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class GroupByReadFailureSpillMetricsTest extends InitializedNullHandlingTest
{
  @TempDir
  Path temporaryDirectory;

  /**
   * A reader that pulls results through a {@link Yielder} releases the merging runner's resources only when it closes
   * the yielder after a failed {@link Yielder#next}, which is after the query itself was closed. The spill must still be
   * part of the statistics published once the last merge buffer goes back.
   */
  @Test
  void reportsSpillMetricsWhenReadingFailsAfterFirstRow() throws Exception
  {
    final int bufferSize = 128 * 1024;
    final var processingConfig = new DruidProcessingConfig()
    {
      @Override
      public int getNumThreads()
      {
        return 2;
      }

      @Override
      public int intermediateComputeSizeBytes()
      {
        return bufferSize;
      }

      @Override
      public String getTmpDir()
      {
        return temporaryDirectory.toString();
      }
    };
    final var groupByConfig = new GroupByQueryConfig()
    {
      @Override
      public HumanReadableBytes getMaxOnDiskStorage()
      {
        return HumanReadableBytes.valueOf(8 * 1024 * 1024);
      }
    };
    final var metrics = new GroupByStatsProvider();
    final var pool = new ForwardingQueryProcessingPool(Execs.multiThreaded(2, "read-failure-metrics-%d"));
    try (var buffers = new CloseableDefaultBlockingPool<>(() -> ByteBuffer.allocate(bufferSize), 2)) {
      final var reservations = new GroupByResourcesReservationPool(buffers, groupByConfig);
      final var mapper = TestHelper.makeJsonMapper();
      final var engine = new GroupingEngine(
          processingConfig,
          Suppliers.ofInstance(groupByConfig),
          reservations,
          mapper,
          mapper,
          QueryRunnerTestHelper.NOOP_QUERYWATCHER,
          metrics
      );
      final var toolChest = new GroupByQueryQueryToolChest(engine, reservations, metrics);
      final var evaluatedRows = new AtomicInteger();
      final HavingSpec failOnSecondRow = new HavingSpec()
      {
        @Override
        public void setQuery(final GroupByQuery query)
        {
          // evaluates rows without looking at the query
        }

        @Override
        public boolean eval(final ResultRow row)
        {
          if (evaluatedRows.incrementAndGet() == 2) {
            throw new IllegalStateException("having failed");
          }
          return true;
        }

        @Override
        public byte[] getCacheKey()
        {
          return new byte[0];
        }
      };
      final GroupByQuery query = GroupByQuery.builder()
          .setDataSource("input")
          .setInterval(QueryRunnerTestHelper.FIRST_TO_THIRD)
          .setGranularity(Granularities.ALL)
          .setDimensions(DefaultDimensionSpec.of("key"))
          .setAggregatorSpecs(new CountAggregatorFactory("rows"))
          .setHavingSpec(failOnSecondRow)
          .setContext(Map.of(
              QueryContexts.QUERY_RESOURCE_ID, "read-failure-metrics",
              QueryContexts.TIMEOUT_KEY, 20_000,
              "bufferGrouperMaxSize", 32,
              "maxOnDiskStorage", "8MiB"
          ))
          .build();
      final var queryMetrics = metrics.getPerQueryStatsContainer(query.context().getQueryResourceId());
      final List<ResultRow> rows = new ArrayList<>();
      for (int i = 0; i < 256; i++) {
        rows.add(ResultRow.of(StringUtils.format("key-%03d", i), 1L));
      }
      final QueryRunner<ResultRow> segment = (queryPlus, response) -> Sequences.simple(rows);

      final Yielder<ResultRow> yielder = Yielders.each(
          toolChest.mergeResults(engine.mergeRunners(pool, List.of(segment)))
                   .run(QueryPlus.wrap(query), ResponseContext.createEmpty())
      );
      try {
        assertFalse(yielder.isDone(), "the first row is returned");
        final var failure = assertThrows(RuntimeException.class, () -> yielder.next(null));
        assertEquals("having failed", Throwables.getRootCause(failure).getMessage());
        assertEquals(1, buffers.getPoolSize(), "the merge buffer stays out of the pool until the reader is closed");
      }
      finally {
        yielder.close();
      }
      pool.shutdown();
      assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));

      assertEquals(2, buffers.getPoolSize(), "buffers returned after the reader was closed");
      assertTrue(queryMetrics.getSpilledBytes() > 0, "test must cause an actual spill");
      final var aggregate = metrics.getStatsSince();
      assertAll(
          () -> assertEquals(queryMetrics.getSpilledBytes(), aggregate.getSpilledBytes(), "reported spill bytes"),
          () -> assertEquals(1, aggregate.getSpilledQueries(), "reported spilled queries")
      );
    }
    finally {
      pool.shutdownNow();
    }
  }
}
