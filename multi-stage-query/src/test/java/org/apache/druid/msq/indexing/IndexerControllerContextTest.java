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

package org.apache.druid.msq.indexing;

import com.google.common.collect.ImmutableMap;
import org.apache.druid.error.DruidException;
import org.apache.druid.indexing.common.task.Tasks;
import org.apache.druid.indexing.overlord.config.ForkingTaskRunnerConfig;
import org.apache.druid.java.util.common.Intervals;
import org.apache.druid.msq.exec.MSQMetricEventBuilder;
import org.apache.druid.msq.indexing.destination.TaskReportMSQDestination;
import org.apache.druid.msq.kernel.controller.ControllerQueryKernelConfig;
import org.apache.druid.msq.util.MultiStageQueryContext;
import org.apache.druid.query.BaseQuery;
import org.apache.druid.query.DruidMetrics;
import org.apache.druid.query.Druids;
import org.apache.druid.query.QueryContext;
import org.apache.druid.query.TableDataSource;
import org.apache.druid.query.scan.ScanQuery;
import org.apache.druid.query.spec.LegacySegmentSpec;
import org.apache.druid.segment.column.ColumnType;
import org.apache.druid.segment.column.RowSignature;
import org.apache.druid.server.coordination.BroadcastDatasourceLoadingSpec;
import org.apache.druid.sql.calcite.planner.ColumnMappings;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

public class IndexerControllerContextTest
{
  @Test
  public void testMakeTaskContextCopiesOnlyWorkerStartupKeys()
  {
    final Map<String, Object> queryContext = ImmutableMap.of(
        BaseQuery.QUERY_ID, "query-id",
        BaseQuery.SQL_QUERY_ID, "sql-query-id",
        MultiStageQueryContext.CTX_MAX_THREADS, 2,
        Tasks.STORE_EMPTY_COLUMNS_KEY, false,
        MultiStageQueryContext.CTX_FINALIZE_AGGREGATIONS, false,
        MultiStageQueryContext.CTX_ARRAY_INGEST_MODE, "array",
        Tasks.PRIORITY_KEY, 100,
        ForkingTaskRunnerConfig.JAVA_OPTS_PROPERTY, "-Xmx1g"
    );

    final LegacyMSQSpec querySpec = makeQuerySpec(queryContext);

    final ControllerQueryKernelConfig queryKernelConfig =
        ControllerQueryKernelConfig.builder()
                                   .maxRetainedPartitionSketchBytes(1)
                                   .destination(querySpec.getDestination())
                                   .build();

    final Map<String, Object> taskContext =
        IndexerControllerContext.makeTaskContext(querySpec, queryKernelConfig, ImmutableMap.of());

    // Keys that workers read from the task context at startup.
    Assertions.assertEquals("query-id", taskContext.get(BaseQuery.QUERY_ID));
    Assertions.assertEquals("sql-query-id", taskContext.get(BaseQuery.SQL_QUERY_ID));
    Assertions.assertEquals(2, taskContext.get(MultiStageQueryContext.CTX_MAX_THREADS));
    Assertions.assertEquals(false, taskContext.get(Tasks.STORE_EMPTY_COLUMNS_KEY));
    Assertions.assertEquals(
        TaskReportMSQDestination.instance().toSelectDestination().getName(),
        taskContext.get(MultiStageQueryContext.CTX_SELECT_DESTINATION)
    );

    // Other query context keys reach workers through the work order, not the task context.
    Assertions.assertFalse(taskContext.containsKey(MultiStageQueryContext.CTX_FINALIZE_AGGREGATIONS));
    Assertions.assertFalse(taskContext.containsKey(MultiStageQueryContext.CTX_ARRAY_INGEST_MODE));
    Assertions.assertFalse(taskContext.containsKey(Tasks.PRIORITY_KEY));
    Assertions.assertFalse(taskContext.containsKey(ForkingTaskRunnerConfig.JAVA_OPTS_PROPERTY));
  }

  @Test
  public void test_makeTaskContext_broadcastDatasourceLoadingDefault()
  {
    final MSQWorkerTask workerTask = makeWorkerTask(Map.of(), Map.of());

    Assertions.assertEquals(BroadcastDatasourceLoadingSpec.ALL, workerTask.getBroadcastDatasourceLoadingSpec());
  }

  @Test
  public void test_makeTaskContext_broadcastDatasourceLoadingNone()
  {
    final MSQWorkerTask workerTask = makeWorkerTask(
        Map.of(BroadcastDatasourceLoadingSpec.CTX_BROADCAST_DATASOURCE_LOADING_MODE, "NONE"),
        Map.of()
    );

    Assertions.assertEquals(BroadcastDatasourceLoadingSpec.NONE, workerTask.getBroadcastDatasourceLoadingSpec());
  }

  @Test
  public void test_makeTaskContext_broadcastDatasourceLoadingOnlyRequired()
  {
    final MSQWorkerTask workerTask = makeWorkerTask(
        Map.of(
            BroadcastDatasourceLoadingSpec.CTX_BROADCAST_DATASOURCE_LOADING_MODE, "ONLY_REQUIRED",
            BroadcastDatasourceLoadingSpec.CTX_BROADCAST_DATASOURCES_TO_LOAD, List.of("ds1", "ds2")
        ),
        Map.of()
    );

    Assertions.assertEquals(
        BroadcastDatasourceLoadingSpec.loadOnly(Set.of("ds1", "ds2")),
        workerTask.getBroadcastDatasourceLoadingSpec()
    );
  }

  @Test
  public void test_makeTaskContext_invalidBroadcastDatasourceLoadingMode()
  {
    assertInvalidQueryContext(
        Map.of(BroadcastDatasourceLoadingSpec.CTX_BROADCAST_DATASOURCE_LOADING_MODE, "only_required"),
        "Invalid value of broadcastDatasourceLoadingMode[only_required]. Allowed values are [ALL, NONE, ONLY_REQUIRED]"
    );
  }

  @Test
  public void test_makeTaskContext_invalidBroadcastDatasourcesToLoad()
  {
    assertInvalidQueryContext(
        Map.of(BroadcastDatasourceLoadingSpec.CTX_BROADCAST_DATASOURCE_LOADING_MODE, "ONLY_REQUIRED"),
        "Set of broadcast datasources to load cannot be null for mode[ONLY_REQUIRED]."
    );
    assertInvalidQueryContext(
        Map.of(
            BroadcastDatasourceLoadingSpec.CTX_BROADCAST_DATASOURCE_LOADING_MODE, "ONLY_REQUIRED",
            BroadcastDatasourceLoadingSpec.CTX_BROADCAST_DATASOURCES_TO_LOAD, "ds1"
        ),
        "Invalid value of broadcastDatasourcesToLoad[ds1]. Please provide a comma-separated list of broadcast"
        + " datasource names. For example: [\"datasourceName1\", \"datasourceName2\"]"
    );
  }

  @Test
  public void test_makeTaskContext_queryTags()
  {
    final Map<String, Object> queryTags = Map.of("team", "query", "attempt", 1);

    Assertions.assertEquals(
        queryTags,
        getMetricTags(makeWorkerTask(Map.of(DruidMetrics.TAGS, queryTags), Map.of()))
    );
  }

  @Test
  public void test_makeTaskContext_controllerTags()
  {
    final Map<String, Object> controllerTags = Map.of("team", "controller");

    Assertions.assertEquals(
        controllerTags,
        getMetricTags(makeWorkerTask(Map.of(), Map.of(DruidMetrics.TAGS, controllerTags)))
    );
  }

  @Test
  public void test_makeTaskContext_controllerTagsReplaceQueryTags()
  {
    final Map<String, Object> queryTags = Map.of("team", "query", "app", "console");
    final Map<String, Object> controllerTags = Map.of("team", "controller");

    Assertions.assertEquals(
        controllerTags,
        getMetricTags(
            makeWorkerTask(Map.of(DruidMetrics.TAGS, queryTags), Map.of(DruidMetrics.TAGS, controllerTags))
        )
    );
  }

  @Test
  public void test_makeTaskContext_skipsQueryTagsThatAreNotAMap()
  {
    final MSQWorkerTask workerTask = makeWorkerTask(Map.of(DruidMetrics.TAGS, "team"), Map.of());

    Assertions.assertFalse(workerTask.getContext().containsKey(DruidMetrics.TAGS));
  }

  private static void assertInvalidQueryContext(final Map<String, Object> queryContext, final String expectedMessage)
  {
    final DruidException e =
        Assertions.assertThrows(DruidException.class, () -> makeWorkerTask(queryContext, Map.of()));

    Assertions.assertEquals(DruidException.Category.INVALID_INPUT, e.getCategory());
    Assertions.assertEquals(expectedMessage, e.getMessage());
  }

  private static Object getMetricTags(final MSQWorkerTask workerTask)
  {
    final MSQMetricEventBuilder metricBuilder = new MSQMetricEventBuilder();
    metricBuilder.setTaskDimensions(workerTask, QueryContext.of(workerTask.getContext()));
    return metricBuilder.getDimension(DruidMetrics.TAGS);
  }

  /**
   * Makes a worker task that has the context from {@link IndexerControllerContext#makeTaskContext}.
   */
  private static MSQWorkerTask makeWorkerTask(
      final Map<String, Object> queryContext,
      final Map<String, Object> controllerTaskContext
  )
  {
    final LegacyMSQSpec querySpec =
        LegacyMSQSpec.builder()
                     .query(
                         Druids.newScanQueryBuilder()
                               .dataSource(new TableDataSource("foo"))
                               .intervals(new LegacySegmentSpec(Intervals.ETERNITY))
                               .columns("dim1")
                               .resultFormat(ScanQuery.ResultFormat.RESULT_FORMAT_COMPACTED_LIST)
                               .build()
                     )
                     .queryContext(QueryContext.of(queryContext))
                     .columnMappings(ColumnMappings.identity(RowSignature.builder().add("dim1", ColumnType.STRING).build()))
                     .destination(TaskReportMSQDestination.instance())
                     .tuningConfig(MSQTuningConfig.defaultConfig())
                     .build();

    final ControllerQueryKernelConfig queryKernelConfig =
        ControllerQueryKernelConfig.builder()
                                   .maxRetainedPartitionSketchBytes(1)
                                   .destination(querySpec.getDestination())
                                   .build();

    return new MSQWorkerTask(
        "controller",
        "foo",
        0,
        IndexerControllerContext.makeTaskContext(querySpec, queryKernelConfig, controllerTaskContext),
        0
    );
  }

  @Test
  public void test_makeTaskContext_forwardsPodTemplateSelectionKey()
  {
    final LegacyMSQSpec querySpec = makeQuerySpec(Map.of());
    final ControllerQueryKernelConfig queryKernelConfig =
        ControllerQueryKernelConfig.builder()
                                   .maxRetainedPartitionSketchBytes(1)
                                   .destination(querySpec.getDestination())
                                   .build();

    final Map<String, Object> taskContext = IndexerControllerContext.makeTaskContext(
        querySpec,
        queryKernelConfig,
        Map.of(Tasks.POD_TEMPLATE_SELECTION_KEY, "compaction")
    );

    Assertions.assertEquals("compaction", taskContext.get(Tasks.POD_TEMPLATE_SELECTION_KEY));
  }

  @Test
  public void test_makeTaskContext_noPodTemplateSelectionKey()
  {
    // The key is read from the controller task context only, not from the query context.
    final LegacyMSQSpec querySpec = makeQuerySpec(Map.of(Tasks.POD_TEMPLATE_SELECTION_KEY, "compaction"));
    final ControllerQueryKernelConfig queryKernelConfig =
        ControllerQueryKernelConfig.builder()
                                   .maxRetainedPartitionSketchBytes(1)
                                   .destination(querySpec.getDestination())
                                   .build();

    final Map<String, Object> taskContext =
        IndexerControllerContext.makeTaskContext(querySpec, queryKernelConfig, Map.of());

    Assertions.assertFalse(taskContext.containsKey(Tasks.POD_TEMPLATE_SELECTION_KEY));
  }

  private static LegacyMSQSpec makeQuerySpec(final Map<String, Object> queryContext)
  {
    return LegacyMSQSpec.builder()
                        .query(
                            Druids.newScanQueryBuilder()
                                  .dataSource(new TableDataSource("foo"))
                                  .intervals(new LegacySegmentSpec(Intervals.ETERNITY))
                                  .columns("dim1")
                                  .resultFormat(ScanQuery.ResultFormat.RESULT_FORMAT_COMPACTED_LIST)
                                  .build()
                        )
                        .queryContext(QueryContext.of(queryContext))
                        .columnMappings(ColumnMappings.identity(RowSignature.builder().add("dim1", ColumnType.STRING).build()))
                        .destination(TaskReportMSQDestination.instance())
                        .tuningConfig(MSQTuningConfig.defaultConfig())
                        .build();
  }
}
