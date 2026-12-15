# Java for Networks - TP6: Secure Communication with SSL/TLS

## Lab Overview

This practical work focuses on securing the multithreaded echo server of the previous lab with TLS.

The main objective is to create a self-signed certificate, set up an `SSLContext` from a keystore, connect a client in testing and production modes, and verify with a traffic capture that the exchanged data is really encrypted.

## Project Structure

The repository is organized into folders grouping the steps of the practical work.

| Folder | Steps | Content |
|--------|-------|---------|
| `Step1-4` | 1 to 4 | Server keystore and TLS server |
| `Step5-7` | 5 to 7 | TLS client, exported certificate and client trust store |
| `Optional` | Optional | Minimal secure chat |

| Step | Description |
|------|-------------|
| Step 1 | Creation of an RSA key pair and a self-signed certificate |
| Step 2 | Inspection of the certificate |
| Step 3 | Implementation of the multithreaded TLS server |
| Step 4 | Test of the server with `openssl s_client` |
| Step 5 | TLS client in testing mode (trust all) |
| Step 6 | TLS client in production mode with a trust store |
| Step 7 | Traffic capture and comparison with a plain TCP server |
| Optional | Secure chat with broadcast to all connected clients |

## Files

| File | Folder | Description |
|------|--------|-------------|
| `server.p12` | `Step1-4`, `Optional` | Server keystore: private key and self-signed certificate |
| `SSLTCPServer.java` | `Step1-4` | Multithreaded TLS echo server |
| `SSLClient.java` | `Step5-7` | TLS client with testing and production modes |
| `server.crt` | `Step5-7` | Server certificate exported from the keystore |
| `truststore.p12` | `Step5-7` | Client trust store containing the server certificate |
| `SSLChatServer.java` | `Optional` | Secure chat server |
| `SSLClient.java` | `Optional` | Chat version of the client, with a listening thread |

## Compilation and Execution

### TLS Server

From the `Step1-4` folder:

```powershell
javac SSLTCPServer.java
java SSLTCPServer
```

By default, the server listens on port 8443 and uses `server.p12` with the password `password123`. Other values can be given on the command line:

```powershell
java SSLTCPServer <port> <keystore> <password>
```

Each client is handled in its own thread. The thread performs the TLS handshake, displays the negotiated protocol and cipher suite, sends a welcome message, and echoes each line prefixed with the client address. Type `quit` to disconnect a client.

### Test with OpenSSL

With the server running:

```powershell
openssl s_client -connect localhost:8443
```

On Windows, use the full path of the OpenSSL executable included with Git:

```powershell
& "C:\Program Files\Git\usr\bin\openssl.exe" s_client -connect localhost:8443
```

### TLS Client in Testing Mode

From the `Step5-7` folder:

```powershell
javac SSLClient.java
java SSLClient localhost 8443 trustall
```

The `trustall` argument accepts any certificate. This mode disables authentication and must only be used for testing.

### TLS Client in Production Mode

Without `trustall`, the client uses the default trust store of the JVM and rejects the self-signed certificate:

```
Handshake failed: PKIX path building failed: unable to find valid certification path to requested target
```

Export the server certificate and import it into a trust store for the client:

```powershell
keytool -exportcert -alias myserver -keystore ..\Step1-4\server.p12 -storepass password123 -rfc -file server.crt
keytool -importcert -noprompt -alias myserver -file server.crt -storetype PKCS12 -keystore truststore.p12 -storepass trustpass
```

Run the client with this trust store:

```powershell
java "-Djavax.net.ssl.trustStore=truststore.p12" "-Djavax.net.ssl.trustStorePassword=trustpass" SSLClient localhost 8443
```

In Windows PowerShell 5.1, the `-D` options must be written in quotes.

In production mode, the client also checks that the certificate was issued for the host name used to connect. Connecting with `localhost` succeeds, while connecting with `127.0.0.1` is rejected.

### Secure Chat

From the `Optional` folder:

```powershell
javac SSLChatServer.java SSLClient.java
java SSLChatServer
```

Start several clients in separate terminals:

```powershell
java SSLClient localhost 8443 trustall
```

Each line sent by a client is broadcast to all the other connected clients. The server keeps the writers of the connected clients in a thread-safe set (`ConcurrentHashMap.newKeySet()`). The chat client uses a separate listening thread to display incoming messages while the user types.