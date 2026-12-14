import java.util.*;

import java.math.BigInteger;

import java.security.SecureRandom;

import java.nio.charset.StandardCharsets;



public class Main {



  // Number of tries

  static final int TRIES = 100;



  // We will Generate two distinct pseudo-prime numbers p and q.

  // t = number of tries for the primality test.

  // Java passes object references by value, so the results are returned

  // through the array: pq[0] = p, pq[1] = q.

  // Returns true if the operation is successful.

  public static boolean primegen(int t, BigInteger[] pq) {



    if (pq == null || pq.length < 2 || t < 1) return false;



    SecureRandom random = new SecureRandom();



//set p to new random big int between 1 and 2048 bits

    BigInteger p = new BigInteger(2048, t, random);

    BigInteger q;



    do {

//set q to new random big int between 1 and 2048 bits

      q = new BigInteger(2048, t, random);

    } while (q.equals(p));



    pq[0] = p;

    pq[1] = q;



    return true;

  }



  // Validate that p and q are two distinct prime numbers

  public static boolean validatePrimes(int t, BigInteger p, BigInteger q) {



    if (p == null || q == null) return false;



    if (p.compareTo(BigInteger.ONE) <= 0 || q.compareTo(BigInteger.ONE) <= 0) return false;



    if (p.equals(q)) return false;



    return p.isProbablePrime(t) && q.isProbablePrime(t);

  }



  // generate RSA keys. returns {n, e, d}

  public static BigInteger[] keygen(BigInteger p, BigInteger q) {



    SecureRandom random = new SecureRandom();



    BigInteger n = p.multiply(q);//generate n



    BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));//calculate phi



    BigInteger e;



    do {

      e = new BigInteger(phi.bitLength(), random);



    } while (e.compareTo(BigInteger.ONE) <= 0 ||

         e.compareTo(phi) >= 0 ||

         !e.gcd(phi).equals(BigInteger.ONE));



    BigInteger d = e.modInverse(phi);//calculate d



    return new BigInteger[] {n, e, d};//return the new vals for the keys

  }



  // encrypt a plaintext number with the public key (e, n)

  public static BigInteger encryption(BigInteger m, BigInteger e, BigInteger n) {



    if (m.signum() < 0 || m.compareTo(n) >= 0) {

//exception handler just incase

      throw new IllegalArgumentException(

        "Message must be between 0 and n-1."

      );

    }



    return m.modPow(e, n);

  }



  // decrypt a ciphertext number with the exponent d and modulus n.

  // with the private key (d, n) this is normal RSA decryption; with the

  // public key (e, n) it undoes something encrypted with the private key.

  public static BigInteger decryption(BigInteger c, BigInteger d, BigInteger n) {



    if (c.signum() < 0 || c.compareTo(n) >= 0) {

//exception handler just incase

      throw new IllegalArgumentException(

        "Ciphertext must be between 0 and n-1."

      );

    }



    return c.modPow(d, n);

  }



  // Encode a string as an unsigned big-endian integer using UTF-8

  public static BigInteger encode(String message) {

//changes the plain text into the UTF-8 font

    byte[] bytes = message.getBytes(StandardCharsets.UTF_8);



    return new BigInteger(1, bytes);

  }



  // Decode an unsigned big-endian integer back into a UTF-8 string

  public static String decode(BigInteger m) {

//changes the cypher text into plain via changing the text from UTF-8 back to its original state

    byte[] bytes = m.toByteArray();



    // drop the leading sign byte BigInteger may add

    if (bytes.length > 1 && bytes[0] == 0) {

      bytes = Arrays.copyOfRange(bytes, 1, bytes.length);

    }



    return new String(bytes, StandardCharsets.UTF_8);

  }



  public static void main(String[] args) {



    Scanner input = new Scanner(System.in);

//formating to make the program pretty

    System.out.println("===== RSA PROGRAM =====");

    System.out.println("1. Generate RSA Keys");

    System.out.println("2. Encrypt Message");

    System.out.println("3. Decrypt with Private Key");

    System.out.println("4. Decrypt with Public Key");



    System.out.print("\nChoose an option: ");

    int choice = input.nextInt();

//collects user input

    if (choice == 1) {

//generates the RSA keys and p+q if the user wants 

      System.out.println("\n===== KEY GENERATION =====");

      System.out.println("1. Generate random primes");

      System.out.println("2. Enter my own p and q");



      System.out.print("\nChoose an option: ");

      int source = input.nextInt();



      BigInteger p;

      BigInteger q;



      if (source == 1) {



        BigInteger[] pq = new BigInteger[2];



        if (!primegen(TRIES, pq)) {

          System.out.println("Prime generation failed.");

          input.close();

          return;

        }



        p = pq[0];

        q = pq[1];



      } else if (source == 2) {



        System.out.print("Enter prime number (p): ");

        p = input.nextBigInteger();



        System.out.print("Enter prime number (q): ");

        q = input.nextBigInteger();



      } else {



        System.out.println("Invalid option.");

        input.close();

        return;

      }



      System.out.println("\nP: " + p);

      System.out.println("Q: " + q);

//until the primes are valid

      if (validatePrimes(TRIES, p, q)) {

//create new keys via method keygen()

        BigInteger[] keys = keygen(p, q);



        BigInteger n = keys[0];

        BigInteger e = keys[1];

        BigInteger d = keys[2];

//prints out generated keys

        System.out.println("\n===== GENERATED KEYS =====");



        System.out.println("Public Exponent (e): " + e);

        System.out.println("Modulus (n): " + n);

        System.out.println("Private Exponent (d): " + d);



      } else {



        System.out.println("Invalid prime numbers.");

      }



    } else if (choice == 2) {



      // Encrypt a string message with the public key

      System.out.println("\n===== ENCRYPTION =====");



      System.out.print("Enter public exponent (e): ");

      BigInteger e = input.nextBigInteger();



      System.out.print("Enter modulus (n): ");

      BigInteger n = input.nextBigInteger();



      input.nextLine(); 



      System.out.print("Enter plaintext message: ");

      String message = input.nextLine();



      // UTF-8 encode the string into a number

      BigInteger m = encode(message);



      System.out.println("\nEncoded plaintext (m): " + m);



      try {

        BigInteger C = encryption(m, e, n);



        System.out.println("Encrypted Message (C): " + C);



      } catch (IllegalArgumentException ex) {



        System.out.println("Message is too long for this modulus.");

      }



    } else if (choice == 3) {



      // Decrypt using the private key, derived from e, p, and q

      System.out.println("\n===== DECRYPT WITH PRIVATE KEY =====");



      System.out.print("Enter prime number (p): ");

      BigInteger p = input.nextBigInteger();



      System.out.print("Enter prime number (q): ");

      BigInteger q = input.nextBigInteger();



      System.out.print("Enter public exponent (e): ");

      BigInteger e = input.nextBigInteger();



      System.out.print("Enter modulus (n): ");

      BigInteger n = input.nextBigInteger();



      System.out.print("Enter ciphertext (C): ");

      BigInteger C = input.nextBigInteger();



      // validate primes

      if (!validatePrimes(TRIES, p, q)) {

        System.out.println("Invalid prime numbers.");

        input.close();

        return;

      }



      // verify entered modulus

      if (!p.multiply(q).equals(n)) {

        System.out.println("Invalid modulus. p * q must equal n.");

        input.close();

        return;

      }



      // calculate euler's totient

      BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));



      // validate e

      if (e.compareTo(BigInteger.ONE) <= 0 || e.compareTo(phi) >= 0 || !e.gcd(phi).equals(BigInteger.ONE)) {



        System.out.println("Invalid public exponent.");

        input.close();

        return;

      }



      // calculate private exponent d automatically

      BigInteger d = e.modInverse(phi);



      try {

        BigInteger M = decryption(C, d, n);



        System.out.println("\nDecrypted number (m): " + M);

        System.out.println("Decoded message: " + decode(M));



      } catch (IllegalArgumentException ex) {



        System.out.println(ex.getMessage());

      }



    } else if (choice == 4) {



      // decrypt a ciphertext that was encrypted with the private key,

      // using the public key (e, n): m = c^e mod n

      System.out.println("\n===== DECRYPT WITH PUBLIC KEY =====");



      System.out.print("Enter public exponent (e): ");

      BigInteger e = input.nextBigInteger();



      System.out.print("Enter modulus (n): ");

      BigInteger n = input.nextBigInteger();



      System.out.print("Enter ciphertext (C): ");

      BigInteger C = input.nextBigInteger();



      try {

        BigInteger M = decryption(C, e, n);



        System.out.println("\nDecrypted number (m): " + M);

        System.out.println("Decoded message: " + decode(M));



      } catch (IllegalArgumentException ex) {



        System.out.println(ex.getMessage());

      }



    } else {



      System.out.println("Invalid option.");

    }



    input.close();

  }

}