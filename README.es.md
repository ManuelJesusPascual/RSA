[English](README.md) | **Español**

# RSA – Confidencialidad e Identidad

> **Proyecto educativo.** Es un ejercicio de la universidad para practicar RSA con
> la Java Cryptography Architecture (JCA). El esquema que implementa **no es
> seguro** y no debe usarse en producción. Los sistemas reales usan
> construcciones estándar y revisadas de JCA o Bouncy Castle: firmas digitales
> (por ejemplo `SHA256withRSA`) y cifrado híbrido (AES-GCM + RSA-OAEP). Consulta
> [Problemas conocidos](#problemas-conocidos).

## Qué hace

El programa simula el envío de un fichero entre un emisor y un receptor. Busca
dos objetivos a la vez:

- **Identidad**: solo el emisor ha podido generar el mensaje.
- **Confidencialidad**: solo el receptor puede leerlo.

Pasos:

1. Genera dos pares de claves RSA-2048 en memoria, uno para el emisor y otro
   para el receptor (`GeneradorClaves.java`).
2. Lee `src/fichero.txt`.
3. Cifra el contenido con la **clave privada del emisor** (capa de identidad).
4. Cifra el resultado, en bloques de 245 bytes, con la **clave pública del
   receptor** (capa de confidencialidad).
5. Escribe el resultado en Base64 en `src/ficheroCifrado.txt`.
6. Invierte el proceso con la clave privada del receptor y la clave pública del
   emisor, y muestra el mensaje recuperado.

Las claves solo existen mientras el programa se ejecuta. No se guarda ninguna
clave en disco.

## Stack

- Java (probado con JDK 21)
- Solo JCA: `KeyPairGenerator`, `Cipher` con `RSA/ECB/PKCS1Padding`, `Base64`
- Sin dependencias externas ni herramienta de build

## Cómo ejecutarlo

Ejecuta estos comandos desde la carpeta del módulo, porque el programa usa
rutas relativas a `src/`:

```bash
cd "Confidencialidad e Identidad"
javac -d out src/Main.java src/GeneradorClaves.java
java -cp out Main
```

Salida esperada con el `src/fichero.txt` incluido:

```
Mensaje: Hola
```

Para probar otro mensaje, edita `src/fichero.txt`. Mantenlo por debajo de 245
bytes (consulta [Problemas conocidos](#problemas-conocidos)).

## Problemas conocidos

Son fallos de diseño del ejercicio original. Se mantienen a propósito y se
documentan aquí.

| Problema | Cómo se resolvería |
|---|---|
| **Cifrar con la clave privada no es firmar.** No garantiza la integridad sobre un hash y no es un esquema de firma estándar. | Firmar con `Signature.getInstance("SHA256withRSA")` (o `RSASSA-PSS`) y verificar con la clave pública del emisor. |
| **Trocear los datos en bloques RSA en lugar de usar cifrado híbrido.** RSA es lento, los bloques no están ligados entre sí y se pueden reordenar o eliminar. | Cifrar los datos con una clave AES aleatoria usando AES-GCM, y cifrar solo esa clave con `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`. |
| **`PKCS1Padding` (v1.5) es vulnerable a ataques de padding oracle de Bleichenbacher.** | Usar padding OAEP para cifrar y PSS o `SHA256withRSA` para firmar. |
| **Los mensajes de más de 245 bytes fallan** con `IllegalBlockSizeException: Data must not be longer than 245 bytes`, porque la capa de la clave privada no se trocea en bloques. | Firmar un hash del mensaje en lugar del mensaje, y usar cifrado híbrido, que no tiene límite de tamaño. |

## Estructura del proyecto

```
Confidencialidad e Identidad/
└── src/
    ├── Main.java             # Flujo de cifrado / descifrado
    ├── GeneradorClaves.java  # Generación del par de claves RSA-2048
    └── fichero.txt           # Entrada de ejemplo
```

## Licencia

[MIT](LICENSE) © Manuel Jesús Pascual
