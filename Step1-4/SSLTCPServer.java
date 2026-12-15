import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.time.LocalDateTime;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

/**
 * Multithreaded TCP server secured with TLS (TP 6, Step 3).
 * <p>
 * Same structure as the multithreaded server of the previous lab: the main
 * thread accepts the connections, and each client is handled in its own
 * thread. The only new part is the SSLContext, built from the keystore that
 * contains the private key and the certificate of the server.
 * <p>
 * Usage: {@code java SSLTCPServer [port] [keystore] [password]}
 */
public class SSLTCPServer {

    /** Port used when none is given. */
    public static final int DEFAULT_PORT = 8443;

    /** Keystore used when none is given. */
    public static final String DEFAULT_KEYSTORE = "server.p12";

    /** Keystore password used when none is given. */
    public static final String DEFAULT_PASSWORD = "password123";

    /** TCP port the server listens on. */
    private final int port;

    /** Path of the PKCS12 keystore. */
    private final String keystorePath;

    /** Password of the keystore and of the private key. */
    private final String password;

    /** True while the server is running. */
    private boolean running = false;

    /** Counter used to assign unique client identifiers. */
    private int nextClientId = 0;

    /**
     * Creates a TLS server.
     *
     * @param port         the TCP port to listen on
     * @param keystorePath the path of the PKCS12 keystore
     * @param password     the password of the keystore
     */
    public SSLTCPServer(int port, String keystorePath, String password) {
        this.port = port;
        this.keystorePath = keystorePath;
        this.password = password;
    }

    /** Creates a TLS server with the default port, keystore and password. */
    public SSLTCPServer() {
        this(DEFAULT_PORT, DEFAULT_KEYSTORE, DEFAULT_PASSWORD);
    }

    /**
     * Builds an SSLContext from the keystore of the server.
     *
     * @param keystorePath the path of the PKCS12 keystore
     * @param password     the password of the keystore
     * @return the initialized SSLContext
     * @throws Exception if the keystore cannot be loaded
     */
    private SSLContext createSSLContext(String keystorePath, String password)
            throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(keystorePath)) {
            ks.load(fis, password.toCharArray());
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
        kmf.init(ks, password.toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), null, null); // no TrustManager: server side
        return context;
    }

    /**
     * Starts the server: accepts TLS connections in an infinite loop and
     * handles each client in its own thread.
     */
    public void launch() {

        SSLServerSocketFactory factory;
        try {
            factory = createSSLContext(keystorePath, password).getServerSocketFactory();
        } catch (Exception e) {
            System.err.println("Cannot load the keystore " + keystorePath
                    + ": " + e.getMessage());
            return;
        }

        try (SSLServerSocket serverSocket = (SSLServerSocket) factory.createServerSocket(port)) {

            running = true;
            System.out.println("SSL server started on port " + port);

            while (true) {
                SSLSocket client = (SSLSocket) serverSocket.accept();
                int clientId = ++nextClientId;
                // handle client in its own thread, as in the previous lab
                new Thread(() -> handleClient(client, clientId),
                        "ClientHandler-" + clientId).start();
            }

        } catch (IOException e) {
            System.err.println("Server error: " + e.getMessage());

        } finally {
            running = false;
        }
    }

    /**
     * Handles one client, in its own thread: performs the TLS handshake, then
     * echoes the lines received, prefixed with the client address, until the
     * client sends "quit" or leaves.
     *
     * @param client   the TLS socket of the client
     * @param clientId the unique identifier of the client
     */
    private void handleClient(SSLSocket client, int clientId) {

        String address = client.getInetAddress().getHostAddress();
        System.out.println(LocalDateTime.now() + " - Client " + clientId
                + " connected: " + address);

        try (SSLSocket socket = client) {

            // The handshake is done in the client's thread, so that a slow or failing handshake does not block the accept loop.
            socket.startHandshake();
            SSLSession session = socket.getSession();
            System.out.println("Client " + clientId + ": "
                    + session.getProtocol() + ", " + session.getCipherSuite());

            BufferedReader reader = new BufferedReader(new InputStreamReader(
                    socket.getInputStream(), StandardCharsets.UTF_8));
            PrintWriter writer = new PrintWriter(
                    socket.getOutputStream(), true, StandardCharsets.UTF_8);

            writer.println("Welcome! Your client ID is " + clientId);

            String msg;
            while ((msg = reader.readLine()) != null) {
                if (msg.equals("quit")) {
                    break;
                }
                String response = address + " > " + msg;
                System.out.println("Client " + clientId + ": " + response);
                writer.println(response);
            }

        } catch (IOException e) {
            // Also catches SSLHandshakeException when the handshake fails
            System.err.println("Client " + clientId + " error: " + e.getMessage());
        }

        System.out.println(LocalDateTime.now() + " - Client " + clientId
                + " disconnected.");
    }

    /**
     * Describes the state of the server.
     *
     * @return the port, the keystore and whether the server is running
     */
    @Override
    public String toString() {
        return "SSLTCPServer[port=" + port + ", keystore=" + keystorePath
                + ", running=" + running + "]";
    }

    /**
     * Starts the server with the port, keystore and password given on the
     * command line, or with the default values.
     *
     * @param args optional port, keystore path and password
     */
    public static void main(String[] args) {
        int port = (args.length >= 1) ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        String keystore = (args.length >= 2) ? args[1] : DEFAULT_KEYSTORE;
        String password = (args.length >= 3) ? args[2] : DEFAULT_PASSWORD;

        new SSLTCPServer(port, keystore, password).launch();
    }
}