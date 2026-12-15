import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.time.LocalDateTime;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;

/**
 * Minimal secure chat server (TP 6, optional part).
 * <p>
 * Same structure as SSLTCPServer: one thread per client over TLS. Instead of
 * echoing a line back to its sender, the server broadcasts it to all the
 * other connected clients. The PrintWriter of each client is kept in a
 * shared, thread-safe set.
 * <p>
 * Usage: {@code java SSLChatServer [port] [keystore] [password]}
 */
public class SSLChatServer {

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

    /** Counter used to assign unique client identifiers. */
    private int nextClientId = 0;

    /** Writers of the connected clients, shared by all the threads. */
    private final Set<PrintWriter> clients = ConcurrentHashMap.newKeySet();

    /**
     * Creates a TLS chat server.
     *
     * @param port         the TCP port to listen on
     * @param keystorePath the path of the PKCS12 keystore
     * @param password     the password of the keystore
     */
    public SSLChatServer(int port, String keystorePath, String password) {
        this.port = port;
        this.keystorePath = keystorePath;
        this.password = password;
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
        context.init(kmf.getKeyManagers(), null, null);
        return context;
    }

    /**
     * Starts the server: accepts TLS connections and handles each client in
     * its own thread.
     */
    public void launch() {

        SSLServerSocketFactory factory;
        try {
            factory = createSSLContext(keystorePath, password)
                    .getServerSocketFactory();
        } catch (Exception e) {
            System.err.println("Cannot load the keystore " + keystorePath
                    + ": " + e.getMessage());
            return;
        }

        try (SSLServerSocket serverSocket =
                     (SSLServerSocket) factory.createServerSocket(port)) {

            System.out.println("SSL chat server started on port " + port);

            while (true) {
                SSLSocket client = (SSLSocket) serverSocket.accept();
                int clientId = ++nextClientId;
                new Thread(() -> handleClient(client, clientId),
                        "ClientHandler-" + clientId).start();
            }

        } catch (IOException e) {
            System.err.println("Server error: " + e.getMessage());
        }
    }

    /**
     * Sends a line to every connected client except the sender.
     *
     * @param message the line to send
     * @param sender  the writer of the sender, or null to send to everyone
     */
    private void broadcast(String message, PrintWriter sender) {
        for (PrintWriter writer : clients) {
            if (writer != sender) {
                writer.println(message);
            }
        }
    }

    /**
     * Handles one client: performs the handshake, adds its writer to the
     * shared set, broadcasts its lines to the others, and removes it when it
     * leaves.
     *
     * @param client   the TLS socket of the client
     * @param clientId the unique identifier of the client
     */
    private void handleClient(SSLSocket client, int clientId) {

        String address = client.getInetAddress().getHostAddress();
        PrintWriter writer = null;

        try (SSLSocket socket = client) {

            socket.startHandshake();

            BufferedReader reader = new BufferedReader(new InputStreamReader(
                    socket.getInputStream(), StandardCharsets.UTF_8));
            writer = new PrintWriter(
                    socket.getOutputStream(), true, StandardCharsets.UTF_8);

            writer.println("Welcome! Your client ID is " + clientId
                    + ". Type quit to leave.");
            broadcast("*** Client " + clientId + " joined the chat ***", writer);
            clients.add(writer);

            System.out.println(LocalDateTime.now() + " - Client " + clientId
                    + " joined: " + address + " (" + clients.size()
                    + " connected)");

            String msg;
            while ((msg = reader.readLine()) != null) {
                if (msg.equals("quit")) {
                    break;
                }
                System.out.println("Client " + clientId + ": " + msg);
                broadcast("Client " + clientId + " > " + msg, writer);
            }

        } catch (IOException e) {
            System.err.println("Client " + clientId + " error: " + e.getMessage());

        } finally {
            if (writer != null) {
                clients.remove(writer);
                broadcast("*** Client " + clientId + " left the chat ***", null);
            }
            System.out.println(LocalDateTime.now() + " - Client " + clientId
                    + " left (" + clients.size() + " connected)");
        }
    }

    /**
     * Starts the chat server with the port, keystore and password given on
     * the command line, or with the default values.
     *
     * @param args optional port, keystore path and password
     */
    public static void main(String[] args) {
        int port = (args.length >= 1) ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        String keystore = (args.length >= 2) ? args[1] : DEFAULT_KEYSTORE;
        String password = (args.length >= 3) ? args[2] : DEFAULT_PASSWORD;

        new SSLChatServer(port, keystore, password).launch();
    }
}