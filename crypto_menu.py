import random
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def nettoyer(texte):
    resultat = ""
    for lettre in texte.upper():
        if lettre in alphabet:
            resultat = resultat + lettre
    return resultat


# César : C = (M + k) mod 26   et   M = (C - k) mod 26
def cesar(texte, k, mode):
    resultat = ""
    for lettre in texte:
        n = alphabet.index(lettre)
        if mode == 1:
            n = (n + k) % 26
        else:
            n = (n - k) % 26
        resultat = resultat + alphabet[n]
    return resultat


# Vigenère : Ci = (Mi + Ki) mod 26, la clé est répétée
def vigenere(texte, cle, mode):
    resultat = ""
    for i in range(len(texte)):
        m = alphabet.index(texte[i])
        k = alphabet.index(cle[i % len(cle)])
        if mode == 1:
            n = (m + k) % 26
        else:
            n = (m - k) % 26
        resultat = resultat + alphabet[n]
    return resultat


# Hill : C = K x P mod 26, avec K inversible modulo 26
def inverse_matrice(K):
    det = (K[0][0] * K[1][1] - K[0][1] * K[1][0]) % 26
    det_inv = 0
    for x in range(26):
        if (det * x) % 26 == 1:
            det_inv = x
    if det_inv == 0:
        return None
    return [[(det_inv * K[1][1]) % 26, (det_inv * -K[0][1]) % 26],
            [(det_inv * -K[1][0]) % 26, (det_inv * K[0][0]) % 26]]


def hill(texte, K):
    if len(texte) % 2 == 1:
        texte = texte + "X"
    resultat = ""
    for i in range(0, len(texte), 2):
        m1 = alphabet.index(texte[i])
        m2 = alphabet.index(texte[i + 1])
        c1 = (K[0][0] * m1 + K[0][1] * m2) % 26
        c2 = (K[1][0] * m1 + K[1][1] * m2) % 26
        resultat = resultat + alphabet[c1] + alphabet[c2]
    return resultat


# Masque jetable : C = M xor K, clé aléatoire de même longueur que M
def texte_vers_bits(texte):
    bits = ""
    for lettre in texte:
        bits = bits + format(ord(lettre), "08b")
    return bits


def bits_vers_texte(bits):
    texte = ""
    for i in range(0, len(bits), 8):
        texte = texte + chr(int(bits[i:i + 8], 2))
    return texte


def xor(a, b):
    resultat = ""
    for i in range(len(a)):
        if a[i] == b[i]:
            resultat = resultat + "0"
        else:
            resultat = resultat + "1"
    return resultat


# AES : chiffrement symétrique par blocs (mode GCM)
def aes_chiffrer(message, cle):
    cipher = AES.new(cle, AES.MODE_GCM)
    chiffre, tag = cipher.encrypt_and_digest(message.encode())
    return cipher.nonce, chiffre, tag


def aes_dechiffrer(nonce, chiffre, tag, cle):
    cipher = AES.new(cle, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(chiffre, tag).decode()


# RSA : n = p*q, phi = (p-1)(q-1), e*d = 1 mod phi, C = M^e mod n, M = C^d mod n
def rsa_trouver_d(e, phi):
    d = 0
    for x in range(1, phi):
        if (e * x) % phi == 1:
            d = x
    return d


# Affine : C = (a x M + b) mod 26   et   M = a^-1 x (C - b) mod 26, avec pgcd(a, 26) = 1
def affine(texte, a, b, mode):
    a_inv = 0
    for x in range(26):
        if (a * x) % 26 == 1:
            a_inv = x
    if a_inv == 0:
        return None
    resultat = ""
    for lettre in texte:
        n = alphabet.index(lettre)
        if mode == 1:
            n = (a * n + b) % 26
        else:
            n = (a_inv * (n - b)) % 26
        resultat = resultat + alphabet[n]
    return resultat


# Menu principal
while True:
    print()
    print("1. César")
    print("2. Vigenère")
    print("3. Hill")
    print("4. Masque jetable")
    print("5. AES")
    print("6. RSA")
    print("7. Affine")
    print("0. Quitter")
    choix = input("Votre choix : ")

    if choix == "0":
        break

    elif choix == "1":
        texte = nettoyer(input("Texte : "))
        k = int(input("Clé k (0 à 25) : "))
        mode = int(input("1 = chiffrer, 2 = déchiffrer : "))
        print("Résultat :", cesar(texte, k, mode))

    elif choix == "2":
        texte = nettoyer(input("Texte : "))
        cle = nettoyer(input("Clé (un mot) : "))
        mode = int(input("1 = chiffrer, 2 = déchiffrer : "))
        print("Résultat :", vigenere(texte, cle, mode))

    elif choix == "3":
        texte = nettoyer(input("Texte : "))
        print("Matrice clé K = [[a, b], [c, d]]")
        a = int(input("a : "))
        b = int(input("b : "))
        c = int(input("c : "))
        d = int(input("d : "))
        K = [[a, b], [c, d]]
        K_inv = inverse_matrice(K)
        if K_inv == None:
            print("Cette matrice n'est pas inversible modulo 26")
        else:
            print("K inverse modulo 26 =", K_inv)
            mode = int(input("1 = chiffrer, 2 = déchiffrer : "))
            if mode == 1:
                print("Résultat :", hill(texte, K))
            else:
                print("Résultat :", hill(texte, K_inv))

    elif choix == "4":
        mode = int(input("1 = chiffrer, 2 = déchiffrer : "))
        if mode == 1:
            M = texte_vers_bits(input("Message : "))
            K = ""
            for i in range(len(M)):
                K = K + random.choice("01")
            C = xor(M, K)
            print("M (bits) :", M)
            print("K (bits) :", K)
            print("C (bits) :", C)
        else:
            C = input("C (bits) : ")
            K = input("K (bits) : ")
            print("Message :", bits_vers_texte(xor(C, K)))

    elif choix == "5":
        message = input("Message : ")
        cle = get_random_bytes(16)
        nonce, chiffre, tag = aes_chiffrer(message, cle)
        print("Clé (hex)    :", cle.hex())
        print("Chiffré (hex):", chiffre.hex())
        print("Déchiffré    :", aes_dechiffrer(nonce, chiffre, tag, cle))

    elif choix == "6":
        p = int(input("p (premier) : "))
        q = int(input("q (premier) : "))
        e = int(input("e : "))
        n = p * q
        phi = (p - 1) * (q - 1)
        d = rsa_trouver_d(e, phi)
        if d == 0:
            print("e n'est pas premier avec phi(n), choisissez un autre e")
        else:
            print("n =", n, " phi(n) =", phi, " d =", d)
            print("Clé publique  : (", n, ",", e, ")")
            print("Clé privée    : (", n, ",", d, ")")
            M = int(input("Message M (nombre < n) : "))
            C = pow(M, e, n)
            print("C =", C)
            print("Déchiffré =", pow(C, d, n))

    elif choix == "7":
        texte = nettoyer(input("Texte : "))
        a = int(input("a (premier avec 26) : "))
        b = int(input("b (0 à 25) : "))
        mode = int(input("1 = chiffrer, 2 = déchiffrer : "))
        resultat = affine(texte, a, b, mode)
        if resultat == None:
            print("a doit être premier avec 26 (pgcd(a, 26) = 1)")
        else:
            print("Résultat :", resultat)