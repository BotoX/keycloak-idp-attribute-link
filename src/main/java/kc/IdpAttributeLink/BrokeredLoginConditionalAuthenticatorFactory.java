package kc.IdpAttributeLink;

import java.util.Arrays;
import java.util.List;

import org.keycloak.Config;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public class BrokeredLoginConditionalAuthenticatorFactory implements ConditionalAuthenticatorFactory {
    public static final String PROVIDER_ID = "conditional-brokered-login";
    public static final String PROVIDER_DISPLAY = "Condition - Brokered Login";
    public static final String PROVIDER_HELP = "Conditional Authenticator which matches if the user has a brokered identity context.";

    protected static final String CONF_NEGATE = "negate";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED,
            AuthenticationExecutionModel.Requirement.DISABLED
    };

    @Override
    public void init(Config.Scope config) {
        // Not used
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // Not used
    }

    @Override
    public void close() {
        // Not used
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return PROVIDER_DISPLAY;
    }

    @Override
    public String getReferenceCategory() {
        return "condition";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return true;
    }

    @Override
    public String getHelpText() {
        return PROVIDER_HELP;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        ProviderConfigProperty negateOutput = new ProviderConfigProperty();
        negateOutput.setType(ProviderConfigProperty.BOOLEAN_TYPE);
        negateOutput.setName(CONF_NEGATE);
        negateOutput.setLabel("Negate output");
        negateOutput.setDefaultValue(Boolean.toString(true));
        negateOutput.setHelpText(
            "Apply a NOT to the check result. When this is true, then the condition will evaluate to true if the user did NOT login with a broker. When this is false, the condition will evaluate to true if the user logged in with a broker.");

        return Arrays.asList(negateOutput);
    }

    @Override
    public ConditionalAuthenticator getSingleton() {
        return BrokeredLoginConditionalAuthenticator.SINGLETON;
    }
}
