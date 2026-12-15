import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.ConnectException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * TLS chat client (TP 6, optional part).
 * <p>
 * Same as the SSLClient of Steps 5 and 6, but the lines sent by the server
 * are displayed by a separate listening thread, as soon as they arrive. In a
 * chat, messages from the other clients can come at any time, and the sender
 * does not get an echo of its own lines. In testing mode (trustAll = true)
 * the client accepts any certificate. In production mode (trustAll = false)
 * it uses the default SSLSocketFactory and the trust store of the JVM, and
 * checks that the certificate matches the host name.
 * <p>
 * Usage: {@code java SSLClient <host> <port> [trustall]}
 */
public class SSLClient {

    /** Name of the server. */
    private final String host;

    /** Port of the server. */
    private final int port;

    /** True to accept any certificate (testing only). */
    private final boolean trustAll;

    /** True once the user has chosen to leave. */
    private volatile boolean closing = false;

    /**
     * Creates a TLS client.
     *
     * @param host     the name of the server, checked against the certificate
     * @param port     the port of the server
     * @param trustAll true to accept any certificate (testing mode)
     */
    public SSLClient(String host, int port, boolean trustAll) {
        this.host = host;
        this.port = port;
        this.trustAll = trustAll;
    }

    /**
     * Creates the socket factory for the chosen mode.
     *
     * @return the socket factory
     * @throws GeneralSecurityException if the SSLContext cannot be created
     */
    private SSLSocketFactory createSocketFactory()
            throws GeneralSecurityException {

        if (!trustAll) {
            // Production mode: default trust store of the JVM
            return (SSLSocketFactory) SSLSocketFactory.getDefault();
        }

        // Testing mode: accepts any certificate. Never use it outside a test.
        TrustManager[] trustAllManager = { new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String t) { }
            public void checkServerTrusted(X509Certificate[] c, String t) { } // accepts everything
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        } };

        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trustAllManager, null);
        return context.getSocketFactory();
    }

    /**
     * Connects to the server, starts the listening thread, then sends the
     * lines typed by the user until the user types "quit".
     *
     * @throws IOException              if the connection or the exchange fails
     * @throws GeneralSecurityException if the SSLContext cannot be created
     */
    public void start() throws IOException, GeneralSecurityException {

        SSLSocketFactory factory = createSocketFactory();

        try (SSLSocket socket = (SSLSocket) factory.createSocket(host, port);
             BufferedReader in = new BufferedReader(
                     new InputStreamReader(System.in, StandardCharsets.UTF_8))) {

            if (!trustAll) {
                // Production mode: also check that the certificate was issued
                // for this host name (CN=localhost)
                SSLParameters params = socket.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                socket.setSSLParameters(params);
            }

            socket.startHandshake();
            SSLSession session = socket.getSession();
            System.out.println("Connected to " + host + ":" + port
                    + (trustAll ? " (testing mode: trust all)" : " (production mode)"));
            System.out.println("Protocol: " + session.getProtocol()
                    + ", cipher suite: " + session.getCipherSuite());

            BufferedReader reader = new BufferedReader(new InputStreamReader(
                    socket.getInputStream(), StandardCharsets.UTF_8));
            PrintWriter writer = new PrintWriter(
                    socket.getOutputStream(), true, StandardCharsets.UTF_8);

            // Listening thread: displays the lines sent by the server as soon
            // as they arrive, while the main thread reads the keyboard.
            Thread listener = new Thread(() -> {
                try {
                    String message;
                    while ((message = reader.readLine()) != null) {
                        System.out.println(message);
                    }
                    if (!closing) {
                        System.out.println("Server closed the connection.");
                        System.exit(0);
                    }
                } catch (IOException e) {
                    if (!closing) {
                        System.err.println("Connection error: " + e.getMessage());
                        System.exit(1);
                    }
                }
            }, "Listener");
            listener.setDaemon(true);
            listener.start();

            String line;
            while ((line = in.readLine()) != null) {
                if (line.equals("quit")) {
                    closing = true;
                }
                writer.println(line);
                if (closing) {
                    break;
                }
            }
            closing = true;
        }

        System.out.println("Client stopped.");
    }

    /**
     * Starts the client. Add "trustall" as third argument for testing mode.
     *
     * @param args the host, the port, and optionally "trustall"
     */
    public static void main(String[] args) {

        if (args.length < 2) {
            System.err.println("Usage: java SSLClient <host> <port> [trustall]");
            return;
        }

        boolean trustAll = args.length >= 3 && args[2].equalsIgnoreCase("trustall");

        try {
            new SSLClient(args[0], Integer.parseInt(args[1]), trustAll).start();

        } catch (NumberFormatException e) {
            System.err.println("Invalid port: " + args[1]);
        } catch (UnknownHostException e) {
            System.err.println("Unknown host: " + args[0]);
        } catch (ConnectException e) {
            System.err.println("Cannot connect: server is not running or unreachable.");
        } catch (SSLHandshakeException e) {
            System.err.println("Handshake failed: " + e.getMessage());
        } catch (IOException | GeneralSecurityException e) {
            System.err.println("Connection error: " + e.getMessage());
        }
    }
}