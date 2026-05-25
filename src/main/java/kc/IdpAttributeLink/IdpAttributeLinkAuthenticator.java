package kc.IdpAttributeLink;

import java.util.Map;
import java.util.Optional;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class IdpAttributeLinkAuthenticator implements Authenticator {

    private static final Logger logger = Logger.getLogger(IdpAttributeLinkAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();

        if (user == null || config == null) {
            context.success();
            return;
        }

        Map<String, String> configMap = config.getConfig();
        String idpAlias = configMap.get(IdpAttributeLinkAuthenticatorFactory.CONF_IDP_ALIAS);
        String attrName = configMap.get(IdpAttributeLinkAuthenticatorFactory.CONF_USER_ATTRIBUTE);

        // 1. Get the current value from the user attribute
        String attrValue = user.getFirstAttribute(attrName);
        if (attrValue == null || attrValue.isEmpty()) {
            logger.debugf("User '%s' lacks attribute '%s'. Skipping IdP linking.", user.getUsername(), attrName);
            context.success();
            return;
        }

        // 2. Find any existing link for this specific IDP alias
        Optional<FederatedIdentityModel> existingLink = context.getSession().users()
                .getFederatedIdentitiesStream(context.getRealm(), user)
                .filter(link -> link.getIdentityProvider().equals(idpAlias))
                .findFirst();

        if (existingLink.isPresent()) {
            String currentExternalId = existingLink.get().getUserId();

            // 3. Compare values. If they differ, replace the link.
            if (!attrValue.equals(currentExternalId)) {
                logger.infof("Updating IdP link for user '%s' on provider '%s'. Old ID: %s, New ID: %s",
                    user.getUsername(), idpAlias, currentExternalId, attrValue);
                context.getSession().users().removeFederatedIdentity(context.getRealm(), user, idpAlias);
                createNewLink(context, user, idpAlias, attrValue);
            } else {
                logger.debugf("User '%s' already has correct link for provider '%s'.", user.getUsername(), idpAlias);
            }
        } else {
            // 4. No link exists at all, create it.
            logger.infof("Creating new IdP link for user '%s' on provider '%s' with ID: %s",
                user.getUsername(), idpAlias, attrValue);
            createNewLink(context, user, idpAlias, attrValue);
        }

        context.success();
    }

    private void createNewLink(AuthenticationFlowContext context, UserModel user, String alias, String externalId) {
        FederatedIdentityModel newLink = new FederatedIdentityModel(alias, externalId, user.getUsername());
        context.getSession().users().addFederatedIdentity(context.getRealm(), user, newLink);
    }

    @Override public void action(AuthenticationFlowContext context) {}
    @Override public boolean requiresUser() { return true; }
    @Override public boolean configuredFor(KeycloakSession s, RealmModel r, UserModel u) { return true; }
    @Override public void setRequiredActions(KeycloakSession s, RealmModel r, UserModel u) {}
    @Override public void close() {}
}
