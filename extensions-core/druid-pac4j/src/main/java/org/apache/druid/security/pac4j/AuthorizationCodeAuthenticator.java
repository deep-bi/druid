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

import com.google.common.base.Supplier;
import com.google.common.base.Suppliers;
import org.pac4j.core.context.WebContext;
import org.pac4j.core.context.session.SessionStore;
import org.pac4j.core.credentials.Credentials;
import org.pac4j.core.credentials.authenticator.Authenticator;
import org.pac4j.core.exception.TechnicalException;
import org.pac4j.oidc.client.OidcClient;
import org.pac4j.oidc.config.OidcConfiguration;
import org.pac4j.oidc.credentials.OidcCredentials;
import org.pac4j.oidc.credentials.authenticator.OidcAuthenticator;

/**
 * Exchanges the authorization code of a login for tokens. Refuses the login if the token response has no ID token,
 * which OIDC requires there. pac4j validates the ID token and its nonce later, but only if there is one.
 * <p>
 * Expects credentials from {@link AuthorizationCodeExtractor}, which never contain an ID token from the callback.
 */
public class AuthorizationCodeAuthenticator implements Authenticator
{
  /**
   * Created on first use, because the constructor of {@link OidcAuthenticator} calls the identity provider. Druid has to
   * start without it.
   */
  private final Supplier<OidcAuthenticator> delegate;

  public AuthorizationCodeAuthenticator(OidcConfiguration configuration, OidcClient client)
  {
    this.delegate = Suppliers.memoize(() -> new OidcAuthenticator(configuration, client));
  }

  @Override
  public void validate(Credentials credentials, WebContext context, SessionStore sessionStore)
  {
    delegate.get().validate(credentials, context, sessionStore);

    if (((OidcCredentials) credentials).getIdToken() == null) {
      // Not a CredentialsException, because pac4j continues without a login after that one.
      throw new TechnicalException("OIDC token response has no ID token");
    }
  }
}
