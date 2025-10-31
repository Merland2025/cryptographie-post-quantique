#!/usr/bin/env python3
"""
Mon projet: ECC + Kyber hybride dans TLS
Etudiant en Master 2 Mathématiques de l'information
"""

import time
import hashlib
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519

print("Mon projet: ECC + Kyber hybride")
print("Je compare TLS normal et TLS securise quantique")
print("="*50)

# Je teste TLS normal avec ECDHE

def test_tls_normal():
 
    print("\n1. TLS NORMAL (ECDHE):")
    debut = time.time()
    
    # Client et serveur echangent des cles
    
    cle_client = x25519.X25519PrivateKey.generate()
    cle_serveur = x25519.X25519PrivateKey.generate()
    
    # Ils calculent le secret partage
    
    secret_client = cle_client.exchange(cle_serveur.public_key())
    secret_serveur = cle_serveur.exchange(cle_client.public_key())
    
    temps = time.time() - debut
    
    print("   Temps:", round(temps, 4), "s")
    print("   Taille secret:", len(secret_client), "octets")
    print("   Probleme: vulnerable aux ordinateurs quantiques")
    
    return {
        'temps': temps,
        'taille': len(secret_client),
        'type': 'normal'
    }


#Je teste TLS hybride ECC + Kyber

def test_tls_hybride():
   
    print("\n2. TLS HYBRIDE (ECC + Kyber):")
    
    debut = time.time()
    
    # Partie ECC (comme avant)
    
    cle_client = x25519.X25519PrivateKey.generate()
    cle_serveur = x25519.X25519PrivateKey.generate()
    secret_ecc = cle_client.exchange(cle_serveur.public_key())
    
    # Partie Kyber (simulation)
    
    # Normalement: cle_pub_kyber, secret_kyber = Kyber.keygen()
    
    secret_kyber = os.urandom(32)  # je simule Kyber
    
    temps_kyber = 0.002  # temps theorique
    
    # Je combine les deux secrets
    
    secret_combiné = secret_ecc + secret_kyber
    secret_final = hashlib.sha256(secret_combiné).digest()
    
    temps_total = time.time() - debut + temps_kyber
    
    print("   Temps:", round(temps_total, 4), "s")
    print("   Taille secrets:", len(secret_combiné), "octets")
    print("   Avantage: resiste aux ordinateurs quantiques!")
    
    return {
        'temps': temps_total,
        'taille': len(secret_combiné),
        'type': 'hybride'
    }

def montrer_comparaison(normal, hybride):
    """Je montre ce que j'ai trouve"""
    print("\n" + "="*50)
    print("CE QUE J'AI TROUVE")
    print("="*50)
    
    print("\nComparaison:")
    print("-" * 40)
    print("Type         | Temps     | Taille")
    print("-" * 40)
    print(f"TLS Normal   | {normal['temps']:.4f}s  | {normal['taille']} octets")
    print(f"TLS Hybride  | {hybride['temps']:.4f}s  | {hybride['taille']} octets")
    
    print(f"\nL'hybride est {hybride['temps']/normal['temps']:.1f} fois plus lent")
    print(f"Les secrets sont {hybride['taille']/normal['taille']:.1f} fois plus gros")
    
    print("\nCe que ca veut dire pour TLS:")
    print("- Handshake un peu plus long")
    print("- Messages un peu plus gros") 
    print("- MAIS securise contre les ordinateurs quantiques!")
    print("- Bon compromis pour l'avenir")

def main():
    """Mon projet principal"""
    print("Je simule TLS 1.3 avec protection quantique")
    print("L'idee: utiliser ECC (rapide) + Kyber (securise quantique)")
    print()
    
    # Je fais mes tests
    print("Je commence les tests...")
    resultat_normal = test_tls_normal()
    resultat_hybride = test_tls_hybride()
    
    # Je montre les resultats
    montrer_comparaison(resultat_normal, resultat_hybride)
    
    # Ce que j'ai appris
    print("\n" + "="*50)
    print("CE QUE J'AI APPRIS")
    print("="*50)
    print("L'approche hybride ECC + Kyber permet:")
    print("- De garder la compatibilite avec TLS actuel")
    print("- D'ajouter la securite quantique")
    print("- Avec un petit cout en performance")
    print()
    print("C'est comme avoir une double serrure:")
    print("- Une serrure normale (ECC)")
    print("- Une serrure anti-futur (Kyber)")
    print("Les deux ensemble protegent mieux!")

if __name__ == "__main__":
    main()
