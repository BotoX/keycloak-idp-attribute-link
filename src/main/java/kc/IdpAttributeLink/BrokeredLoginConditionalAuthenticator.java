package kc.IdpAttributeLink;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class BrokeredLoginConditionalAuthenticator implements ConditionalAuthenticator {
    public static final BrokeredLoginConditionalAuthenticator SINGLETON = new BrokeredLoginConditionalAuthenticator();

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        AuthenticatorConfigModel authConfig = context.getAuthenticatorConfig();

        boolean negateOutput;
        if (authConfig != null && authConfig.getConfig() != null) {
        negateOutput = Boolean.parseBoolean(
            authConfig.getConfig().getOrDefault(BrokeredLoginConditionalAuthenticatorFactory.CONF_NEGATE, "true"));
        } else {
            negateOutput = true; // Negate output by default
        }

        return negateOutput ^ (context.getAuthenticationSession().getAuthNote(PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT) != null);
    }

    @Override
    public void action(AuthenticationFlowContext afc) {
        // Not used
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession ks, RealmModel rm, UserModel um) {
        // Not used
    }

    @Override
    public void close() {
        // Not used
    }
}
