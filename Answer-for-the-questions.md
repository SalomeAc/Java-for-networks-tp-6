## Step 2 - Certificate inspection

**1. Who is the owner?**

CN=localhost, OU=3RTS, O=ENSEA, L=Cergy, 
ST=Ile-de-France, C=FR.

**2. Who is the issuer, and what does it tell you about a self-signed certificate?**

The issuer is identical to the owner. The certificate is 
self-signed because it was signed using its own private 
key rather than by an external Certificate Authority (CA).

**3. Which signature algorithm and key size are used?**

- Signature algorithm: SHA256withRSA.
- Key size: 2048 bits (RSA).

**4. Until when is it valid?**

December 15, 2027, at 08:31:31 CET.

## Step 4 - Server testing with OpenSSL

**Which TLS version and cipher suite were negotiated?**

- TLS version: TLS 1.3.
- Cipher suite: TLS_AES_256_GCM_SHA384.

## Step 6 - SSLClient in production mode

**1. Why does the handshake fail?**

The handshake fails because the server uses a self-signed
certificate that is not trusted by the default JVM
truststore. The client cannot establish a valid
certification path to a trusted Certificate Authority (CA),
resulting in a PKIX path building error.

**2. What does the truststore contain, and what is the
difference with the keystore of the server?**

The client truststore contains the trusted server
certificate (trustedCertEntry), including its public key.

The server keystore contains the server's private key
and its self-signed certificate (PrivateKeyEntry).

## Step 7 - Is it really encrypted?

**What can an attacker on the network still see
(addresses, ports, sizes, timing)?**

Although TLS encrypts the application data, an attacker
can still observe:

- Source and destination IP addresses.
- Source and destination port numbers.
- Packet sizes.
- Packet transmission times and intervals.
- Connection duration.

However, a passive attacker cannot directly read the
encrypted application messages.



