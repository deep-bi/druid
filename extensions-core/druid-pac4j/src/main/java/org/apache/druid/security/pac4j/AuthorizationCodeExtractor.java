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

import com.nimbusds.oauth2.sdk.AuthorizationCode;
import org.pac4j.core.context.WebContext;
import org.pac4j.core.context.session.SessionStore;
import org.pac4j.core.credentials.Credentials;
import org.pac4j.core.exception.TechnicalException;
import org.pac4j.oidc.client.OidcClient;
import org.pac4j.oidc.config.OidcConfiguration;
import org.pac4j.oidc.credentials.OidcCredentials;
import org.pac4j.oidc.credentials.extractor.OidcExtractor;

import java.util.Optional;

/**
 * Reads login callbacks of the OIDC authorization code flow, the only flow that Druid requests
 * ({@code response_type=code}). Refuses a callback without an authorization code, and ignores tokens next to the code,
 * because Druid gets its tokens from the token endpoint.
 */
public class AuthorizationCodeExtractor extends OidcExtractor
{
  public AuthorizationCodeExtractor(OidcConfiguration configuration, OidcClient client)
  {
    super(configuration, client);
  }

  @Override
  public Optional<Credentials> extract(WebContext context, SessionStore sessionStore)
  {
    final Optional<Credentials> credentials = super.extract(context, sessionStore);
    if (credentials.isEmpty()) {
      return credentials;
    }

    final AuthorizationCode code = ((OidcCredentials) credentials.get()).getCode();
    if (code == null) {
      throw new TechnicalException("OIDC callback has no authorization code");
    }

    final OidcCredentials codeOnly = new OidcCredentials();
    codeOnly.setCode(code);
    return Optional.of(codeOnly);
  }
}
