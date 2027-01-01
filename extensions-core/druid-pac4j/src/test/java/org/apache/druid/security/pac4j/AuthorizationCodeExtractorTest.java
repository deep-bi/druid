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
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.pac4j.core.context.WebContext;
import org.pac4j.core.context.session.SessionStore;
import org.pac4j.oidc.client.OidcClient;
import org.pac4j.oidc.config.OidcConfiguration;
import org.pac4j.oidc.credentials.OidcCredentials;

import java.net.URI;
import java.util.Collections;
import java.util.Optional;

public class AuthorizationCodeExtractorTest
{
  @Test
  public void testTokensNextToTheCodeAreIgnored()
  {
    final OidcConfiguration configuration = new OidcConfiguration();
    configuration.setProviderMetadata(
        new OIDCProviderMetadata(
            new Issuer("http://localhost"),
            Collections.singletonList(SubjectType.PUBLIC),
            URI.create("http://localhost/jwks")
        )
    );
    final OidcClient client = Mockito.mock(OidcClient.class);
    Mockito.when(client.computeFinalCallbackUrl(Mockito.any())).thenReturn("http://localhost/callback");
    Mockito.when(client.getStateSessionAttributeName()).thenReturn("stateAttribute");

    final WebContext context = Mockito.mock(WebContext.class);
    final String idToken = new PlainJWT(new JWTClaimsSet.Builder().subject("alice").build()).serialize();
    Mockito.when(context.getRequestParameters()).thenReturn(
        ImmutableMap.of(
            "code", new String[]{"code"},
            "state", new String[]{"state"},
            "id_token", new String[]{idToken},
            "access_token", new String[]{"opaque"},
            "token_type", new String[]{"Bearer"}
        )
    );
    final SessionStore sessionStore = Mockito.mock(SessionStore.class);
    Mockito.when(sessionStore.get(context, "stateAttribute")).thenReturn(Optional.of(new State("state")));

    final OidcCredentials credentials = (OidcCredentials) new AuthorizationCodeExtractor(configuration, client)
        .extract(context, sessionStore)
        .orElseThrow();

    Assertions.assertEquals("code", credentials.getCode().getValue());
    Assertions.assertNull(credentials.getIdToken());
    Assertions.assertNull(credentials.getAccessToken());
  }
}
