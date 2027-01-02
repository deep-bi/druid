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

package org.apache.druid.security.pac4j;

import com.google.common.collect.ImmutableMap;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.apache.druid.java.util.common.StringUtils;
import org.apache.druid.metadata.DefaultPasswordProvider;
import org.apache.druid.server.security.AuthConfig;
import org.apache.druid.server.security.AuthenticationResult;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;
import org.pac4j.core.exception.TechnicalException;

import javax.servlet.Filter;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runs OIDC logins through the filter of {@link Pac4jAuthenticator}, against an identity provider on localhost.
 */
public class Pac4jAuthenticatorTest
{
  private static final String CLIENT_ID = "druid";
  private static final String PAGE = "/unified-console.html";
  private static final String NO_CODE = "OIDC callback has no authorization code";

  private HttpServer identityProvider;
  private final AtomicInteger userInfoRequests = new AtomicInteger();
  private boolean idTokenInTokenResponse = true;
  private String issuer;
  private RSAKey signingKey;
  private Filter filter;

  // State of the browser
  private final Map<String, Cookie> cookies = new HashMap<>();
  private String state;
  private String nonce;

  @Before
  public void setUp() throws Exception
  {
    signingKey = new RSAKeyGenerator(2048).keyID("key").generate();
    identityProvider = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    issuer = StringUtils.format("http://localhost:%d", identityProvider.getAddress().getPort());
    identityProvider.createContext(
        "/.well-known/openid-configuration",
        exchange -> respond(
            exchange,
            StringUtils.format(
                "{\"issuer\":\"%1$s\",\"authorization_endpoint\":\"%1$s/auth\",\"token_endpoint\":\"%1$s/token\","
                + "\"userinfo_endpoint\":\"%1$s/userinfo\",\"jwks_uri\":\"%1$s/jwks\","
                + "\"response_types_supported\":[\"code\"],\"subject_types_supported\":[\"public\"],"
                + "\"id_token_signing_alg_values_supported\":[\"RS256\"]}",
                issuer
            )
        )
    );
    identityProvider.createContext(
        "/jwks",
        exchange -> respond(exchange, new JWKSet(signingKey.toPublicJWK()).toString())
    );
    identityProvider.createContext(
        "/token",
        exchange -> respond(
            exchange,
            StringUtils.format(
                "{\"token_type\":\"Bearer\",\"expires_in\":600,\"access_token\":\"opaque\"%s}",
                idTokenInTokenResponse ? StringUtils.format(",\"id_token\":\"%s\"", idToken()) : ""
            )
        )
    );
    identityProvider.createContext(
        "/userinfo",
        exchange -> {
          userInfoRequests.incrementAndGet();
          respond(exchange, "{\"sub\":\"alice\"}");
        }
    );
    identityProvider.start();

    filter = createFilter();
  }

  @After
  public void tearDown()
  {
    identityProvider.stop(0);
  }

  @Test
  public void testLoginWithAuthorizationCode() throws Exception
  {
    startLogin();
    Assert.assertNull(openPage());

    startLogin();
    final Response callback = callback(ImmutableMap.of("code", "code"));

    Assert.assertEquals(HttpServletResponse.SC_FOUND, callback.status);
    final AuthenticationResult result = openPage();
    Assert.assertNotNull(result);
    Assert.assertEquals("alice", result.getIdentity());
    Assert.assertEquals("authorizer", result.getAuthorizerName());
    Assert.assertEquals("pac4j", result.getAuthenticatedBy());
    Assert.assertEquals(1, userInfoRequests.get());
  }

  @Test
  public void testLoginWithoutIdTokenIsRefused() throws Exception
  {
    idTokenInTokenResponse = false;
    startLogin();

    assertRefused(ImmutableMap.of("code", "code"), "OIDC token response has no ID token");
    Assert.assertEquals(0, userInfoRequests.get());
  }

  @Test
  public void testLoginWithIdTokenOnlyInCallbackIsRefused() throws Exception
  {
    idTokenInTokenResponse = false;
    startLogin();

    assertRefused(ImmutableMap.of("code", "code", "id_token", idToken()), "OIDC token response has no ID token");
    Assert.assertEquals(0, userInfoRequests.get());
  }

  @Test
  public void testIdTokenWithAnotherNonceIsRefused() throws Exception
  {
    startLogin();
    nonce = "other";

    final TechnicalException exception = refusedCallback(ImmutableMap.of("code", "code"));
    Assert.assertTrue(exception.toString(), exception.getCause() instanceof BadJWTException);
    Assert.assertEquals(0, userInfoRequests.get());
  }

  @Test
  public void testFilterIsCreatedWhileIdentityProviderIsDown()
  {
    identityProvider.stop(0);

    Assert.assertNotNull(createFilter());
  }

  @Test
  public void testCallbackWithAccessTokenInsteadOfCodeIsRefused() throws Exception
  {
    startLogin();

    assertRefused(ImmutableMap.of("access_token", "opaque", "token_type", "Bearer"), NO_CODE);
  }

  @Test
  public void testCallbackWithIdTokenInsteadOfCodeIsRefused() throws Exception
  {
    startLogin();

    assertRefused(ImmutableMap.of("id_token", idToken()), NO_CODE);
  }

  @Test
  public void testCallbackWithBothTokensInsteadOfCodeIsRefused() throws Exception
  {
    startLogin();

    assertRefused(ImmutableMap.of("id_token", idToken(), "access_token", "opaque", "token_type", "Bearer"), NO_CODE);
  }

  @Test
  public void testCallbackWithErrorDoesNotLogIn() throws Exception
  {
    startLogin();
    final Response callback = callback(ImmutableMap.of("error", "access_denied"));

    Assert.assertEquals(HttpServletResponse.SC_FOUND, callback.status);
    Assert.assertNull(openPage());
  }

  private void assertRefused(Map<String, String> callbackParameters, String message) throws Exception
  {
    Assert.assertEquals(message, refusedCallback(callbackParameters).getMessage());
  }

  private TechnicalException refusedCallback(Map<String, String> callbackParameters) throws Exception
  {
    TechnicalException exception = null;
    try {
      callback(callbackParameters);
    }
    catch (TechnicalException e) {
      exception = e;
    }

    Assert.assertNull(openPage());
    Assert.assertNotNull("Callback was not refused", exception);
    return exception;
  }

  /**
   * Opens a page without being logged in, and keeps what the redirect to the identity provider contains.
   */
  private void startLogin() throws Exception
  {
    cookies.clear();
    final Response response = send(PAGE, Collections.emptyMap());
    Assert.assertEquals(HttpServletResponse.SC_FOUND, response.status);

    final Map<String, List<String>> parameters = URLUtils.parseParameters(URI.create(response.location).getRawQuery());
    Assert.assertEquals(Collections.singletonList("code"), parameters.get("response_type"));
    state = parameters.get("state").get(0);
    nonce = parameters.get("nonce").get(0);
  }

  private Response callback(Map<String, String> parameters) throws Exception
  {
    final Map<String, String> withState = new HashMap<>(parameters);
    withState.put("state", state);
    return send(Pac4jCallbackResource.SELF_URL, withState);
  }

  /**
   * Returns null if the filter doesn't let the request through.
   */
  private AuthenticationResult openPage() throws Exception
  {
    return send(PAGE, Collections.emptyMap()).authenticationResult;
  }

  private Response send(String path, Map<String, String> parameters) throws Exception
  {
    final Map<String, Object> attributes = new HashMap<>();
    final Map<String, String[]> parameterMap = new HashMap<>();
    parameters.forEach((name, value) -> parameterMap.put(name, new String[]{value}));
    final HttpSession session = Mockito.mock(HttpSession.class);
    Mockito.when(session.getId()).thenReturn("session");
    Mockito.when(session.getAttributeNames()).thenReturn(Collections.emptyEnumeration());

    final HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
    Mockito.when(request.getMethod()).thenReturn("GET");
    Mockito.when(request.getScheme()).thenReturn("http");
    Mockito.when(request.getServerName()).thenReturn("localhost");
    Mockito.when(request.getServerPort()).thenReturn(8888);
    Mockito.when(request.getRequestURI()).thenReturn(path);
    Mockito.when(request.getRequestURL())
           .thenAnswer(invocation -> new StringBuffer("http://localhost:8888").append(path));
    Mockito.when(request.getHeaderNames()).thenReturn(Collections.emptyEnumeration());
    Mockito.when(request.getParameterMap()).thenReturn(parameterMap);
    Mockito.when(request.getParameter(ArgumentMatchers.any()))
           .thenAnswer(invocation -> parameters.get(invocation.<String>getArgument(0)));
    Mockito.when(request.getCookies()).thenReturn(cookies.values().toArray(new Cookie[0]));
    Mockito.when(request.getSession()).thenReturn(session);
    Mockito.when(request.getSession(ArgumentMatchers.anyBoolean())).thenReturn(session);
    Mockito.when(request.getAttribute(ArgumentMatchers.any()))
           .thenAnswer(invocation -> attributes.get(invocation.<String>getArgument(0)));
    Mockito.doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
           .when(request).setAttribute(ArgumentMatchers.any(), ArgumentMatchers.any());

    final Response result = new Response();
    final HttpServletResponse response = Mockito.mock(HttpServletResponse.class);
    Mockito.when(response.getWriter()).thenReturn(Mockito.mock(PrintWriter.class));
    Mockito.doAnswer(invocation -> result.status = invocation.getArgument(0))
           .when(response).setStatus(ArgumentMatchers.anyInt());
    Mockito.doAnswer(invocation -> result.location = invocation.getArgument(1))
           .when(response).setHeader(ArgumentMatchers.eq("Location"), ArgumentMatchers.any());
    Mockito.doAnswer(invocation -> {
      final Cookie cookie = invocation.getArgument(0);
      return cookie.getMaxAge() == 0 ? cookies.remove(cookie.getName()) : cookies.put(cookie.getName(), cookie);
    }).when(response).addCookie(ArgumentMatchers.any());

    filter.doFilter(
        request,
        response,
        (servletRequest, servletResponse) -> result.authenticationResult =
            (AuthenticationResult) servletRequest.getAttribute(AuthConfig.DRUID_AUTHENTICATION_RESULT)
    );
    return result;
  }

  private String idToken()
  {
    final Instant now = Instant.now();
    final SignedJWT token = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.getKeyID()).build(),
        new JWTClaimsSet.Builder()
            .issuer(issuer)
            .audience(CLIENT_ID)
            .subject("alice")
            .claim("nonce", nonce)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(600)))
            .build()
    );
    try {
      token.sign(new RSASSASigner(signingKey));
    }
    catch (JOSEException e) {
      throw new RuntimeException(e);
    }
    return token.serialize();
  }

  private Filter createFilter()
  {
    return new Pac4jAuthenticator(
        "pac4j",
        "authorizer",
        new Pac4jCommonConfig(false, new DefaultPasswordProvider("passphrase"), null),
        createOidcConfig(),
        () -> null
    ).getFilter();
  }

  private OIDCConfig createOidcConfig()
  {
    return new OIDCConfig(
        CLIENT_ID,
        new DefaultPasswordProvider("secret"),
        issuer + "/.well-known/openid-configuration",
        null,
        null,
        null
    );
  }

  private static void respond(HttpExchange exchange, String json) throws IOException
  {
    final byte[] body = StringUtils.toUtf8(json);
    exchange.getResponseHeaders().set("Content-Type", "application/json");
    exchange.sendResponseHeaders(HttpServletResponse.SC_OK, body.length);
    exchange.getResponseBody().write(body);
    exchange.close();
  }

  private static class Response
  {
    private int status;
    private String location;
    private AuthenticationResult authenticationResult;
  }
}
