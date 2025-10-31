#!/usr/bin/env python3
"""
Mon projet: Etude des canaux caches
Projet etudiant - Securite des systemes
"""

import time
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

print("Projet: Analyse des canaux caches")
print("Comparaison AES standard vs AES protege")
print("="*50)

def aes_standard(texte, cle):
    """Version AES standard"""
    # Je m'assure que le texte fait 16 octets pour AES
    if len(texte) < 16:
        texte = texte.ljust(16, b' ')
    elif len(texte) > 16:
        texte = texte[:16]
    
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(cle), modes.CBC(iv))
    encryptor = cipher.encryptor()
    resultat = encryptor.update(texte) + encryptor.finalize()
    return resultat

def aes_avec_protection(texte, cle):
    """Version AES avec protection contre les canaux caches"""
    # Meme preparation des donnees
    if len(texte) < 16:
        texte = texte.ljust(16, b' ')
    elif len(texte) > 16:
        texte = texte[:16]
    
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(cle), modes.CBC(iv))
    encryptor = cipher.encryptor()
    
    # Je mesure le temps au debut
    debut = time.time()
    
    # Chiffrement normal
    resultat = encryptor.update(texte) + encryptor.finalize()
    
    # Pour proteger contre l'analyse du temps, j'ajoute un delai fixe
    temps_passe = time.time() - debut
    delai_fixe = 0.002  # 2 millisecondes constantes
    
    if temps_passe < delai_fixe:
        time.sleep(delai_fixe - temps_passe)
    
    return resultat

def mesurer_performances():
    """Je mesure les differences de temps"""
    print("Mesure en cours...")
    print()
    
    cle = os.urandom(16)
    message = b"message test aes"
    
    # Je vais tester plusieurs fois
    temps_standard = []
    temps_protege = []
    
    for essai in range(8):
        print(f"Essai {essai + 1}/8", end=" - ")
        
        # Test version standard
        debut = time.time()
        aes_standard(message, cle)
        temps_std = time.time() - debut
        temps_standard.append(temps_std)
        
        # Test version protegee
        debut = time.time()
        aes_avec_protection(message, cle)
        temps_pro = time.time() - debut
        temps_protege.append(temps_pro)
        
        print(f"Standard: {temps_std:.4f}s, Protege: {temps_pro:.4f}s")
    
    return temps_standard, temps_protege

def analyser_resultats(temps_std, temps_pro):
    """J'analyse les resultats obtenus"""
    print()
    print("="*50)
    print("ANALYSE DES RESULTATS")
    print("="*50)
    
    # Calcul des moyennes
    moyenne_std = sum(temps_std) / len(temps_std)
    moyenne_pro = sum(temps_pro) / len(temps_pro)
    
    # Calcul des variations (ecart entre plus rapide et plus lent)
    variation_std = max(temps_std) - min(temps_std)
    variation_pro = max(temps_pro) - min(temps_pro)
    
    print("Temps moyens de chiffrement:")
    print(f"  AES standard:   {moyenne_std:.6f} secondes")
    print(f"  AES protege:    {moyenne_pro:.6f} secondes")
    
    print()
    print("Variation des temps (stabilite):")
    print(f"  AES standard:   {variation_std:.6f} secondes")
    print(f"  AES protege:    {variation_pro:.6f} secondes")
    
    print()
    print("Interpretation:")
    if variation_pro < variation_std:
        print("  La version protegee a des temps plus stables")
        print("  Elle est donc moins vulnerable aux attaques par le temps")
    else:
        print("  La protection pourrait etre amelioree")
    
    print()
    print("Les canaux caches exploitent:")
    print("  - Les differences de temps d'execution")
    print("  - La consommation electrique du processeur")
    print("  - Les emissions electromagnetiques")

def exemple_implementation():
    """Je montre comment on implemente en C"""
    print()
    print("="*50)
    print("EXEMPLE D'IMPLEMENTATION EN C")
    print("="*50)
    
    print("""
#include <stdint.h>

// Fonction avec protection basique
void aes_masque(uint8_t* data, uint8_t* key) {
    uint8_t masque[16];
    
    // Generation d'un masque aleatoire
    for(int i=0; i<16; i++) {
        masque[i] = rand() % 256;
    }
    
    // Application du masque aux donnees
    for(int i=0; i<16; i++) {
        data[i] = data[i] ^ masque[i];
    }
    
    // Chiffrement AES normal
    aes_encrypt(data, key);
    
    // Retrait du masque
    for(int i=0; i<16; i++) {
        data[i] = data[i] ^ masque[i];
    }
}
""")

def main():
    """Fonction principale du projet"""
    print("Etude des vulnerabilites par canaux caches")
    print("et des methodes de protection pour AES")
    print()
    
    # Execution des tests
    temps_standard, temps_protege = mesurer_performances()
    
    # Analyse des resultats
    analyser_resultats(temps_standard, temps_protege)
    
    # Exemple technique
    exemple_implementation()
    
    # Conclusion
    print()
    print("="*50)
    print("CONCLUSION DU PROJET")
    print("="*50)
    print("Les canaux caches representent une menace reelle")
    print("pour les systemes cryptographiques.")
    print()
    print("Les protections etudiees:")
    print("- Operations a temps constant")
    print("- Masquage des donnees sensibles") 
    print("- Ajout de delais artificiels")
    print("- Randomisation des executions")
    print()
    print("Ce projet montre l'importance de proteger")
    print("non seulement l'algorithme, mais aussi son")
    print("implementation contre les fuites d'information.")

if __name__ == "__main__":
    main()
