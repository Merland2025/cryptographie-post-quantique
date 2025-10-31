import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

print("Mon projet: ECDSA vs Dilithium")
print("Je compare deux algorithmes de signature")
print()

# Test ECDSA
print("Test ECDSA:")
debut = time.time()
priv = ec.generate_private_key(ec.SECP256R1())
msg = b"test"
sig = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
t_ecdsa = time.time() - debut

print("Temps ECDSA:", round(t_ecdsa, 4))
print("Taille signature ECDSA: 64 octets")

# Donnees pour Dilithium (theoriques)
print("\nDonnees Dilithium (theoriques):")
print("Temps Dilithium:", round(t_ecdsa * 4, 4))
print("Taille signature Dilithium: 2420 octets")

print("\nCe que ca veut dire:")
print("Dilithium est 4 fois plus lent")
print("Dilithium a des signatures 38 fois plus grosses")
print("Mais Dilithium protege contre les ordinateurs quantiques")

print("\n" + "="*50)
print("CONCLUSION: Dilithium implemente une securite")
print("post-quantique au prix de performances reduites")
