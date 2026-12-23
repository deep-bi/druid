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

import com.sun.net.httpserver.HttpServer;
import org.apache.druid.java.util.common.StringUtils;
import org.apache.hadoop.conf.Configuration;
import org.apache.ranger.admin.client.RangerAdminRESTClient;
import org.apache.ranger.plugin.util.ServicePolicies;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;

/**
 * Downloads policies with the client that Ranger uses by default. {@link RangerAuthorizerTest} reads them from a file, so
 * it doesn't notice when the dependencies of the REST client are missing.
 */
public class RangerAdminRESTClientTest
{
  private static final String SERVICE_NAME = "cl1_druid";
  private static final String PROPERTY_PREFIX = "ranger.plugin.druid";
  private static final String POLICIES = "{"
                                         + "\"serviceName\":\"cl1_druid\","
                                         + "\"serviceId\":16,"
                                         + "\"policyVersion\":2,"
                                         + "\"policyUpdateTime\":1520156978000,"
                                         + "\"policies\":[{\"id\":62,\"name\":\"alice-test\",\"service\":\"cl1_druid\"}]"
                                         + "}";

  private HttpServer server;
  private RangerAdminRESTClient client;
  private volatile int responseStatus;

  @Before
  public void setUp() throws Exception
  {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext(
        "/service/plugins/policies/download/" + SERVICE_NAME,
        exchange -> {
          final boolean isKnownVersion = exchange.getRequestURI().getQuery().contains("lastKnownVersion=2");
          // Set before the response is sent, so that the test sees it when the client returns
          responseStatus = isKnownVersion ? HttpURLConnection.HTTP_NOT_MODIFIED : HttpURLConnection.HTTP_OK;
          if (isKnownVersion) {
            exchange.sendResponseHeaders(responseStatus, -1);
          } else {
            final byte[] response = StringUtils.toUtf8(POLICIES);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(responseStatus, response.length);
            try (OutputStream out = exchange.getResponseBody()) {
              out.write(response);
            }
          }
          exchange.close();
        }
    );
    server.start();

    final Configuration configuration = new Configuration(false);
    configuration.set(
        PROPERTY_PREFIX + ".policy.rest.url",
        // This constructor adds the brackets that an IPv6 address needs
        new URI(
            "http",
            null,
            server.getAddress().getAddress().getHostAddress(),
            server.getAddress().getPort(),
            null,
            null,
            null
        ).toString()
    );
    client = new RangerAdminRESTClient();
    client.init(SERVICE_NAME, RangerAuthorizer.RANGER_DRUID_APPID, PROPERTY_PREFIX, configuration);
  }

  @After
  public void tearDown()
  {
    server.stop(0);
  }

  @Test
  public void testDownloadsPolicies() throws Exception
  {
    final ServicePolicies policies = client.getServicePoliciesIfUpdated(-1, 0);

    Assert.assertEquals(SERVICE_NAME, policies.getServiceName());
    Assert.assertEquals(Long.valueOf(2), policies.getPolicyVersion());
    Assert.assertEquals(1, policies.getPolicies().size());
    Assert.assertEquals("alice-test", policies.getPolicies().get(0).getName());
  }

  @Test
  public void testReturnsNullWhenPoliciesAreNotModified() throws Exception
  {
    Assert.assertNull(client.getServicePoliciesIfUpdated(2, 0));
    // The client also returns null for other responses, such as 404
    Assert.assertEquals(HttpURLConnection.HTTP_NOT_MODIFIED, responseStatus);
  }
}
