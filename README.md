**English** | [Español](README.es.md)

# RSA – Confidentiality and Identity

> **Educational project.** This is a university exercise to practise RSA with the
> Java Cryptography Architecture (JCA). The scheme it implements is **not secure**
> and must not be used in production. Real systems use standard, reviewed
> constructions from JCA or Bouncy Castle: digital signatures (for example
> `SHA256withRSA`) and hybrid encryption (AES-GCM + RSA-OAEP). See
> [Known issues](#known-issues).

## What it does

The program simulates sending a file between a sender and a receiver. It aims
for two goals at once:

- **Identity**: only the sender could have produced the message.
- **Confidentiality**: only the receiver can read it.

Steps:

1. Generate two RSA-2048 key pairs in memory, one for the sender and one for
   the receiver (`GeneradorClaves.java`).
2. Read `src/fichero.txt`.
3. Encrypt the content with the **sender's private key** (identity layer).
4. Encrypt the result, in 245-byte blocks, with the **receiver's public key**
   (confidentiality layer).
5. Write the result as Base64 to `src/ficheroCifrado.txt`.
6. Reverse the process with the receiver's private key and the sender's public
   key, and print the recovered message.

The keys exist only while the program runs. No key is stored on disk.

## Stack

- Java (tested with JDK 21)
- JCA only: `KeyPairGenerator`, `Cipher` with `RSA/ECB/PKCS1Padding`, `Base64`
- No external dependencies and no build tool

## How to run

Run these commands from the module folder, because the program uses relative
paths to `src/`:

```bash
cd "Confidencialidad e Identidad"
javac -d out src/Main.java src/GeneradorClaves.java
java -cp out Main
```

Expected output with the included `src/fichero.txt`:

```
Mensaje: Hola
```

To try another message, edit `src/fichero.txt`. Keep it under 245 bytes (see
[Known issues](#known-issues)).

## Known issues

These are design flaws of the original exercise. They are kept on purpose and
documented here.

| Issue | How it would be solved |
|---|---|
| **Encrypting with the private key is not signing.** It gives no integrity guarantee over a hash and is not a standard signature scheme. | Sign with `Signature.getInstance("SHA256withRSA")` (or `RSASSA-PSS`) and verify with the sender's public key. |
| **Splitting data into RSA blocks instead of hybrid encryption.** RSA is slow, blocks are not bound together, and they can be reordered or dropped. | Encrypt the data with a random AES key using AES-GCM, and encrypt only that key with `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`. |
| **`PKCS1Padding` (v1.5) is vulnerable to Bleichenbacher padding-oracle attacks.** | Use OAEP padding for encryption and PSS or `SHA256withRSA` for signatures. |
| **Messages over 245 bytes fail** with `IllegalBlockSizeException: Data must not be longer than 245 bytes`, because the private-key layer is not split into blocks. | Sign a hash of the message instead of the message itself, and use hybrid encryption, which has no size limit. |

## Project structure

```
Confidencialidad e Identidad/
└── src/
    ├── Main.java             # Encrypt / decrypt flow
    ├── GeneradorClaves.java  # RSA-2048 key pair generation
    └── fichero.txt           # Sample input
```

## License

[MIT](LICENSE) © Manuel Jesús Pascual
