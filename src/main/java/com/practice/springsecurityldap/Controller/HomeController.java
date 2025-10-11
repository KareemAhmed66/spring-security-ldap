package com.practice.springsecurityldap.Controller;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class HomeController {

    private static final Logger logger = LoggerFactory.getLogger(HomeController.class);

    // Basic authenticated endpoint - any authenticated user
    @GetMapping("/")
    @PreAuthorize("isAuthenticated()")
    public String home() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String username = auth != null ? auth.getName() : "anonymous";

        logger.info("Home endpoint accessed by user: {} with authorities: {}", username, auth.getAuthorities());
        return "Welcome to Spring Security LDAP API - Controller Authorization Enabled";
    }


    @GetMapping("/user")
    @PreAuthorize("hasRole('USER')")
    public Map<String, Object> getUserInfo() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();

        logger.info("User info endpoint accessed by user: {} with authorities: {}",
            authentication.getName(), authentication.getAuthorities());

        Map<String, Object> userInfo = new HashMap<>();
        userInfo.put("username", authentication.getName());
        userInfo.put("authorities", authentication.getAuthorities());
        userInfo.put("authenticated", authentication.isAuthenticated());
        userInfo.put("message", "User level access granted");
        userInfo.put("controlledBy", "Controller @PreAuthorize annotation");

        return userInfo;
    }

    @GetMapping("/manager")
    @PreAuthorize("hasRole('MANAGER')")
    public Map<String, Object> getManagerInfo() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();

        logger.info("Manager endpoint accessed by user: {} with authorities: {}",
            authentication.getName(), authentication.getAuthorities());

        Map<String, Object> managerInfo = new HashMap<>();
        managerInfo.put("message", "Manager access granted - you have MANAGER role");
        managerInfo.put("username", authentication.getName());
        managerInfo.put("authorities", authentication.getAuthorities());
        managerInfo.put("accessLevel", "MANAGER");
        managerInfo.put("controlledBy", "Controller @PreAuthorize('hasRole(MANAGER)')");

        return managerInfo;
    }

    @GetMapping("/public")
    public Map<String, String> getPublicInfo() {
        logger.info("Public endpoint accessed (no authentication required)");

        Map<String, String> info = new HashMap<>();
        info.put("message", "This is a public endpoint");
        info.put("access", "No authentication required");
        info.put("controlledBy", "No authorization - public access");

        return info;
    }
}

