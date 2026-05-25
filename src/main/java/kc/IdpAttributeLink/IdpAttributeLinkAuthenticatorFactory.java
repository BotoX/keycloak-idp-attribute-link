package kc.IdpAttributeLink;

import java.util.ArrayList;
import java.util.List;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public class IdpAttributeLinkAuthenticatorFactory implements AuthenticatorFactory {

    public static final String ID = "idp-attribute-link";

    public static final String CONF_IDP_ALIAS = "idp.alias";
    public static final String CONF_USER_ATTRIBUTE = "user.attribute";

    public static final List<ProviderConfigProperty> CONFIG_PROPERTIES = new ArrayList<ProviderConfigProperty>();

    static {
        ProviderConfigProperty idpAlias = new ProviderConfigProperty();
        idpAlias.setType(ProviderConfigProperty.STRING_TYPE);
        idpAlias.setName(CONF_IDP_ALIAS);
        idpAlias.setLabel("IDP Alias");
        idpAlias.setDefaultValue("");
        idpAlias.setHelpText("The alias of the Identity Provider to link to.");
        CONFIG_PROPERTIES.add(idpAlias);

        ProviderConfigProperty userAttr = new ProviderConfigProperty();
        userAttr.setType(ProviderConfigProperty.STRING_TYPE);
        userAttr.setName(CONF_USER_ATTRIBUTE);
        userAttr.setLabel("User Attribute");
        userAttr.setDefaultValue("");
        userAttr.setHelpText(
            "The name of the user attribute containing the external ID.");
        CONFIG_PROPERTIES.add(userAttr);
    }

    @Override
    public String getDisplayType() {
        return "Identity Provider Attribute Link";
    }

    @Override
    public String getReferenceCategory() {
        return "linking";
    }

    @Override
    public boolean isConfigurable() { return true; }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new IdpAttributeLinkAuthenticator();
    }

    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getHelpText() {
        return "Links a user to an IdP if a specific attribute is found.";
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }
}