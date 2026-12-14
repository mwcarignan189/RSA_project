# RSA_project

A command-line Java program that implements the RSA algorithm using java.math.BigInteger. It can generate RSA keys, encrypt text messages, and decrypt ciphertexts with either the private key or the public key.

Requirements
Java Development Kit (JDK) 8 or newer
Compile and Run
javac Main.java
java Main
Menu Options

When the program starts, it shows a menu:

1. Generate RSA Keys
2. Encrypt Message
3. Decrypt with Private Key
4. Decrypt with Public Key

1.Generate RSA keys 
you will have 2 options
generate random primes 
use primes provided by the user

2. Encrypt message
enter the public key and a text message which will then be encrypted

3. Decrypt with Private Key
enter p,q,e,n and the cypher text
the program then will validate the inputs 
then will decrypt the cypher text

4. Decrypt with Private key
enter e,n and the cyphertext 
the prigram will then dycrypt the encoded message

Methods 

1 primegen(int t, BigInteger[] pq)	
Generates two distinct pseudo-prime numbers using t tries for the primality test. Results are returned in pq[0] (p) and pq[1] (q). Returns true on success.

2 validatePrimes(int t, BigInteger p, BigInteger q)	
Checks that p and q are distinct primes.

3 keygen(BigInteger p, BigInteger q)
Returns {n, e, d}, where n = p × q, e is coprime to φ(n), and d is the inverse of e modulo φ(n).

4 encryption(BigInteger m, BigInteger e, BigInteger n)
Returns m^e mod n.

5 decryption(BigInteger c, BigInteger d, BigInteger n)
Returns c^d mod n. Pass the private exponent d for normal decryption, or the public exponent e to decrypt something encrypted with the private key.

6 encode(String message)
Converts a string to a number using UTF-8 and new BigInteger(1, bytes).

7 decode(BigInteger m)
Converts a number back to a string using UTF-8.

Notes
This is a learning project. It uses textbook RSA without padding, so it is not suitable for protecting real data.
Messages longer than the modulus allows are rejected with an error message.