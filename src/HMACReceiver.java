import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * Project: Lab 5
 * Purpose Details: Web Services and HMAC
 * Course: IST 242
 * Author: Matthew Sulpizio
 * Date Developed: 4/13/2026
 * Last Date Changed: 4/17/2026
 * Rev:
 */
public class HMACReceiver {

    /**
     * Default constructor for HMACReceiver.
     */
    public HMACReceiver() {
    }

    /**
     * Shared secret key used for HMAC generation and verification.
     */
    private static final String SECRET_KEY = "secret_key";

    /**
     * Port used by the HTTP receiver.
     */
    private static final int PORT = 8000;

    /**
     * Starts the receiver web service.
     *
     * @param args Command-line arguments not used by this program.
     * @throws IOException Thrown if the server cannot be created or started.
     */
    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
        server.createContext("/verify", new VerifyHandler());
        server.setExecutor(null);

        System.out.println("HMAC Receiver started on port " + PORT);
        System.out.println("Waiting for sender request...");
        server.start();
    }

    /**
     * Generates an HMAC-SHA256 value from the given message and key.
     *
     * @param message The message to protect.
     * @param key The shared secret key.
     * @return The URL-safe Base64-encoded HMAC value.
     */
    public static String generateHmac(String message, String key) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            SecretKeySpec keySpec =
                    new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
            mac.init(keySpec);

            byte[] rawHmac = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(rawHmac);
        } catch (Exception e) {
            throw new RuntimeException("Error generating HMAC: " + e.getMessage(), e);
        }
    }

    /**
     * Parses the URL query string into a map of parameters.
     *
     * @param query The query string from the HTTP request.
     * @return A map containing query parameter names and values.
     */
    public static Map<String, String> parseQuery(String query) {
        Map<String, String> parameters = new HashMap<>();

        if (query == null || query.isEmpty()) {
            return parameters;
        }

        String[] pairs = query.split("&");

        for (String pair : pairs) {
            String[] parts = pair.split("=", 2);
            String key = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
            String value = parts.length > 1
                    ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8)
                    : "";
            parameters.put(key, value);
        }

        return parameters;
    }

    /**
     * Handles incoming verification requests.
     */
    static class VerifyHandler implements HttpHandler {

        /**
         * Receives the message and HMAC, regenerates the HMAC, compares values,
         * and sends a response back to the sender.
         *
         * @param exchange The current HTTP exchange.
         * @throws IOException Thrown if an input/output error occurs.
         */
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();
            Map<String, String> params = parseQuery(query);

            String receivedMessage = params.getOrDefault("message", "");
            String receivedHmac = params.getOrDefault("hmac", "");

            String generatedHmac = generateHmac(receivedMessage, SECRET_KEY);

            System.out.println("\n===== HMAC RECEIVER OUTPUT =====");
            System.out.println("Message received: " + receivedMessage);
            System.out.println("SHA/HMAC received: " + receivedHmac);
            System.out.println("SHA/HMAC generated: " + generatedHmac);
            System.out.println("Received HMAC length: " + receivedHmac.length());
            System.out.println("Generated HMAC length: " + generatedHmac.length());

            boolean isValid = generatedHmac.equals(receivedHmac);

            System.out.println("Integrity check passed: " + isValid);

            String response;
            if (isValid) {
                response = "VALID: Message integrity verified successfully.";
            } else {
                response = "INVALID: Message integrity failed.";
            }

            exchange.sendResponseHeaders(200, response.getBytes(StandardCharsets.UTF_8).length);
            OutputStream os = exchange.getResponseBody();
            os.write(response.getBytes(StandardCharsets.UTF_8));
            os.close();
        }
    }
}