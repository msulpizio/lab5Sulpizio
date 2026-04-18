import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URLEncoder;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Scanner;

/**
 * Project: Lab 5
 * Purpose Details: Web Services and HMAC
 * Course: IST 242
 * Author: Matthew Sulpizio
 * Date Developed: 4/13/2026
 * Last Date Changed: 4/17/2026
 * Rev:
 */
public class HMACSender {

    /**
     * Default constructor for HMACSender.
     */
    public HMACSender() {
    }

    /**
     * Shared secret key used for HMAC generation.
     */
    private static final String SECRET_KEY = "secret_key";

    /**
     * URL of the receiver web service.
     */
    private static final String RECEIVER_URL = "http://localhost:8000/verify";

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
     * Sends the message and HMAC to the receiver web service.
     *
     * @param args Command-line arguments not used by this program.
     * @throws Exception Thrown if a connection or read error occurs.
     */
    public static void main(String[] args) throws Exception {
        Scanner scanner = new Scanner(System.in);

        System.out.print("Enter the message to send: ");
        String message = scanner.nextLine();

        String hmacValue = generateHmac(message, SECRET_KEY);

        System.out.println("\n===== HMAC SENDER OUTPUT =====");
        System.out.println("Message sent: " + message);
        System.out.println("SHA/HMAC sent: " + hmacValue);

        String encodedMessage = URLEncoder.encode(message, StandardCharsets.UTF_8);
        String encodedHmac = URLEncoder.encode(hmacValue, StandardCharsets.UTF_8);

        String fullUrl = RECEIVER_URL + "?message=" + encodedMessage + "&hmac=" + encodedHmac;

        URL url = new URL(fullUrl);
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setRequestMethod("GET");

        int responseCode = connection.getResponseCode();
        System.out.println("Response Code: " + responseCode);

        BufferedReader in = new BufferedReader(
                new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8)
        );

        String inputLine;
        StringBuilder response = new StringBuilder();

        while ((inputLine = in.readLine()) != null) {
            response.append(inputLine);
        }

        in.close();
        connection.disconnect();
        scanner.close();

        System.out.println("Receiver response: " + response);
    }
}