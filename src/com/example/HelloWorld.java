package com.example;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.io.ObjectInputStream;
import java.io.FileInputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class HelloWorld {

    // Hardcoded credentials
    private static final String DB_URL = "jdbc:mysql://prod-db.internal:3306/users";
    private static final String DB_USER = "admin";
    private static final String DB_PASSWORD = "SuperSecret123!";
    private static final String API_KEY = loadApiKey();
    private static final String AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    private static String loadApiKey() {
        String configuredApiKey = System.getProperty("API_KEY");
        if (configuredApiKey == null) {
            return null;
        }

        configuredApiKey = configuredApiKey.trim();
        return configuredApiKey.isEmpty() ? null : configuredApiKey;
    }

    private static String requireApiKey() {
        if (API_KEY == null) {
            throw new IllegalStateException("API_KEY must be configured before use");
        }
        return API_KEY;
    }

    public static void main(String[] args) throws Exception {
        String userInput = args.length > 0 ? args[0] : "admin";

        // SQL Injection
        Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + userInput + "'");

        // Insecure deserialization
        ObjectInputStream ois = new ObjectInputStream(new FileInputStream(userInput));
        Object obj = ois.readObject();

        // SSRF - unvalidated URL from user input
        URL url = new URL(args[1]);
        HttpURLConnection httpConn = (HttpURLConnection) url.openConnection();
        httpConn.getInputStream();

        // Weak cryptography (ECB mode, hardcoded key)
        byte[] key = "1234567890123456".getBytes();
        SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);

        // Command injection
        Runtime.getRuntime().exec("ping " + userInput);

        // Path traversal
        FileInputStream fis = new FileInputStream("/data/files/" + userInput);

        System.out.println("Hello, " + userInput);
    }
}
// trigger scan 1783359574
// Scan test 1783361346
// OAuth flow test 1783365960
// retry 1783366059
// clean OAuth test 1783369847
// trigger scan demo 2
// cleanup demo trigger 1
// webhook test Wed Jul 15 20:39:55 PDT 2026
// webhook test push Wed Jul 15 22:11:43 PDT 2026
