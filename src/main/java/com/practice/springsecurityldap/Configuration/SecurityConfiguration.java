package com.practice.springsecurityldap.Configuration;


import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.ldap.core.support.BaseLdapPathContextSource;
import org.springframework.ldap.core.support.LdapContextSource;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.ldap.authentication.BindAuthenticator;
import org.springframework.security.ldap.authentication.LdapAuthenticationProvider;
import org.springframework.security.ldap.search.FilterBasedLdapUserSearch;
import org.springframework.security.ldap.userdetails.DefaultLdapAuthoritiesPopulator;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
@EnableGlobalMethodSecurity(prePostEnabled = true, securedEnabled = true, jsr250Enabled = true)
public class SecurityConfiguration {

    private static final Logger logger = LoggerFactory.getLogger(SecurityConfiguration.class);

    @Value("${spring.ldap.urls}")
    private String ldapUrl;

    @Value("${spring.ldap.base}")
    private String ldapBase;

    @Value("${spring.ldap.username}")
    private String ldapUsername;

    @Value("${spring.ldap.password}")
    private String ldapPassword;

    @Value("${spring.ldap.UserSearchBase}")
    private String ldapUserSearchBase;

    @Autowired
    private JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint;

    @Autowired
    private JwtAuthenticationFilter jwtAuthenticationFilter;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        logger.info("Configuring Security Filter Chain - Controller-based Authorization");
        logger.debug("Setting up JWT-based stateless authentication with controller-level authorization");

        http.csrf(csrf -> {
            csrf.disable();
            logger.debug("CSRF protection disabled for REST API");
        })
        .authorizeHttpRequests(authz -> {
            // Only specify truly public endpoints here
            // All authorization decisions will be made at controller level
            authz.antMatchers("/api/auth/login", "/api/auth/register", "/api/public").permitAll()
                 .anyRequest().authenticated(); // Just require authentication, authorization handled by controllers

            logger.debug("Authorization rules configured:");
            logger.debug("- Public endpoints: /api/auth/login, /api/auth/register, /api/public");
            logger.debug("- All other endpoints: Authentication required, Authorization controlled by @PreAuthorize");
        })
        .exceptionHandling(ex -> {
            ex.authenticationEntryPoint(jwtAuthenticationEntryPoint);
            logger.debug("JWT authentication entry point configured");
        })
        .sessionManagement(session -> {
            session.sessionCreationPolicy(SessionCreationPolicy.STATELESS);
            logger.debug("Session management set to STATELESS");
        })
        .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        logger.debug("JWT authentication filter added before UsernamePasswordAuthenticationFilter");
        logger.info("Security Filter Chain configuration completed - Authorization delegated to controllers");

        return http.build();
    }

    @Bean
    public LdapContextSource contextSource() {
        logger.info("Configuring LDAP Context Source");
        logger.debug("LDAP URL: {}", ldapUrl);
        logger.debug("LDAP Base DN: {}", ldapBase);
        logger.debug("LDAP Admin DN: {}", ldapUsername);
        logger.debug("LDAP Password: [PROTECTED]");

        LdapContextSource contextSource = new LdapContextSource();
        contextSource.setUrl(ldapUrl);
        contextSource.setBase(ldapBase);
        contextSource.setUserDn(ldapUsername);
        contextSource.setPassword(ldapPassword);

        logger.info("LDAP Context Source configured successfully");
        return contextSource;
    }

    @Bean
    public BindAuthenticator bindAuthenticator() {
        logger.info("Configuring LDAP Bind Authenticator");

        BindAuthenticator bindAuthenticator = new BindAuthenticator(contextSource());
        bindAuthenticator.setUserSearch(new FilterBasedLdapUserSearch(ldapUserSearchBase, "cn={0}", contextSource()));

        logger.debug("User search filter configured: cn={{0}}");
        //if user search base is empty it will use the context source ase
        logger.debug("User search base: {}",ldapUserSearchBase);
        logger.info("LDAP Bind Authenticator configured successfully");

        return bindAuthenticator;
    }

    @Bean
    public DefaultLdapAuthoritiesPopulator authoritiesPopulator() {
        logger.info("Configuring LDAP Authorities Populator");

        DefaultLdapAuthoritiesPopulator authoritiesPopulator =
            new DefaultLdapAuthoritiesPopulator(contextSource(), "ou=groups");


        authoritiesPopulator.setGroupRoleAttribute("cn");
        authoritiesPopulator.setGroupSearchFilter("(uniqueMember={0})"); // or "(member={0})" depending on your LDAP schema
        authoritiesPopulator.setRolePrefix("ROLE_");
        authoritiesPopulator.setConvertToUpperCase(true);
        authoritiesPopulator.setDefaultRole("ROLE_USER");

        logger.debug("Group search base: ou=groups");
        logger.debug("Group role attribute: cn");
        logger.debug("Group search filter: (uniqueMember={{0}})");
        logger.debug("Role prefix: ROLE_");
        logger.debug("Convert to uppercase: true");
        logger.debug("Default role: ROLE_USER");
        logger.info("LDAP Authorities Populator configured successfully");

        return authoritiesPopulator;
    }

    @Bean
    public LdapAuthenticationProvider ldapAuthenticationProvider() {
        logger.info("Configuring LDAP Authentication Provider");

        LdapAuthenticationProvider provider = new LdapAuthenticationProvider(bindAuthenticator(), authoritiesPopulator());

        logger.debug("LDAP Authentication Provider created with bind authenticator and authorities populator");
        logger.info("LDAP Authentication Provider configured successfully");

        return provider;
    }

    @Bean
    public AuthenticationManager authenticationManager(HttpSecurity http) throws Exception {
        logger.info("Configuring Authentication Manager");

        AuthenticationManagerBuilder authenticationManagerBuilder =
            http.getSharedObject(AuthenticationManagerBuilder.class);
        authenticationManagerBuilder.authenticationProvider(ldapAuthenticationProvider());

        logger.debug("LDAP Authentication Provider added to Authentication Manager");

        AuthenticationManager authManager = authenticationManagerBuilder.build();
        logger.info("Authentication Manager configured successfully");

        return authManager;
    }
}
