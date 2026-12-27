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

package org.apache.druid.server.emitter;

import com.google.common.base.Throwables;
import org.apache.druid.java.util.common.StringUtils;
import org.apache.druid.metadata.DefaultPasswordProvider;
import org.apache.druid.server.security.DefaultTLSCertificateChecker;
import org.apache.druid.server.security.TLSUtils;
import org.asynchttpclient.AsyncHttpClient;
import org.asynchttpclient.RequestBuilder;
import org.asynchttpclient.Response;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import java.net.InetAddress;
import java.security.cert.CertificateException;
import java.util.concurrent.ExecutionException;

public class HttpEmitterModuleTest
{
  private static final String PASSWORD = "druid123";
  private static final String CERTIFICATE_HOST = "localhost";
  private static final String OTHER_HOST = "druid.example.com";

  private Server server;
  private ServerConnector connector;

  @BeforeEach
  public void setUp() throws Exception
  {
    final SslContextFactory.Server sslContextFactory = new SslContextFactory.Server();
    sslContextFactory.setKeyStorePath(getResourcePath("server.jks"));
    sslContextFactory.setKeyStorePassword(PASSWORD);
    sslContextFactory.setKeyManagerPassword(PASSWORD);

    // Turn off the server's own host name check, so that only the client's check decides. Without a handler, the server
    // answers every request that reaches it with a 404.
    final HttpConfiguration httpConfiguration = new HttpConfiguration();
    httpConfiguration.addCustomizer(new SecureRequestCustomizer(false));

    server = new Server();
    connector = new ServerConnector(
        server,
        new SslConnectionFactory(sslContextFactory, "http/1.1"),
        new HttpConnectionFactory(httpConfiguration)
    );
    server.addConnector(connector);
    server.start();
  }

  @AfterEach
  public void tearDown() throws Exception
  {
    server.stop();
  }

  @Test
  public void testHttpsServerWithMatchingHostname() throws Exception
  {
    Assertions.assertEquals(404, sendRequest(CERTIFICATE_HOST, true).getStatusCode());
  }

  @Test
  public void testHttpsServerWithOtherHostname()
  {
    final ExecutionException e = Assertions.assertThrows(
        ExecutionException.class,
        () -> sendRequest(OTHER_HOST, true)
    );
    Assertions.assertInstanceOf(CertificateException.class, Throwables.getRootCause(e));
  }

  @Test
  public void testHttpsServerWithOtherHostnameAndValidationDisabled() throws Exception
  {
    Assertions.assertEquals(404, sendRequest(OTHER_HOST, false).getStatusCode());
  }

  private Response sendRequest(final String host, final boolean validateHostnames) throws Exception
  {
    final SSLContext sslContext = new TLSUtils.ClientSSLContextBuilder()
        .setTrustStorePath(getResourcePath("truststore.jks"))
        .setTrustStorePasswordProvider(new DefaultPasswordProvider(PASSWORD))
        .setValidateHostnames(validateHostnames)
        .setCertificateChecker(new DefaultTLSCertificateChecker())
        .build();

    try (AsyncHttpClient client = HttpEmitterModule.createAsyncHttpClient(
        "HttpEmitterModuleTest-%d",
        "HttpEmitterModuleTest-Timer-%d",
        sslContext
    )) {
      return client.executeRequest(
          new RequestBuilder()
              .setUrl(StringUtils.format("https://%s:%d/", host, connector.getLocalPort()))
              // Skip name resolution, so that every host name leads to the test server.
              .setAddress(InetAddress.getLoopbackAddress())
      ).get();
    }
  }

  private static String getResourcePath(final String name)
  {
    return HttpEmitterModuleTest.class.getClassLoader().getResource(name).getFile();
  }
}
