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

package org.apache.druid.security.ranger.authorizer;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

/**
 * Ranger loads the audit destinations by class name and fails the authorizer creation when an enabled one is missing, so a
 * missing dependency on the artifact of a destination is only noticed at runtime.
 */
@RunWith(Parameterized.class)
public class RangerAuditDestinationTest
{
  @Parameterized.Parameters(name = "{0}")
  public static Object[] destinations()
  {
    return new Object[]{
        "org.apache.ranger.audit.destination.AmazonCloudWatchAuditDestination",
        "org.apache.ranger.audit.destination.ElasticSearchAuditDestination",
        "org.apache.ranger.audit.destination.FileAuditDestination",
        "org.apache.ranger.audit.destination.HDFSAuditDestination",
        "org.apache.ranger.audit.destination.Log4JAuditDestination",
        "org.apache.ranger.audit.destination.SolrAuditDestination",
        "org.apache.ranger.audit.provider.kafka.KafkaAuditProvider"
    };
  }

  private final String className;

  public RangerAuditDestinationTest(String className)
  {
    this.className = className;
  }

  @Test
  public void testDestinationCanBeCreated() throws Exception
  {
    Assert.assertNotNull(Class.forName(className).getDeclaredConstructor().newInstance());
  }
}
