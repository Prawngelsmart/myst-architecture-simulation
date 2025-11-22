# from myst_simulation.host import Host
# from myst_simulation.ic import MystProcessingIC
# from myst_simulation.malicious_ic import LyingIC, ColludingIC, leaked_shares
# from myst_simulation.protocols import run_dkpg_simulation
# from myst_simulation.constants import CURVE

# # --- Helper functions for scenarios ---

# def run_decryption_scenario(host_id, message, quorum, pub_key):
#     host = Host(host_id, pub_key)
#     success = host.perform_distributed_decryption(message, quorum)
#     print("\n--- Decryption Result ---")
#     if success:
#         print(f"✅ SUCCESS: Message was correctly decrypted for '{host_id}'.")
#     else:
#         print(f"❌ FAILURE: Message was NOT correctly decrypted for '{host_id}'.")
#     print("-----------------------------------")

# def run_signing_scenario(host_id, message, quorum, pub_key):
#     """Helper function to run a full signing scenario for a given host."""
#     host = Host(host_id, pub_key)
#     signature = host.perform_distributed_signing(message, quorum)

#     print("\n--- Signing Result ---")
#     if signature:
#         print(f"✅ SUCCESS: Generated a valid signature for '{host_id}'.")
#     else:
#         print(f"❌ FAILURE: Signature generation or verification failed for '{host_id}'.")
#     print("-----------------------------------")


# def attempt_secret_reconstruction(quorum, real_Y_agg):
#     print("\n--- 🕵️ Attacker trying to reconstruct the full secret key from leaked shares ---")
    
#     num_leaked = len(leaked_shares["secret_x_i"])
#     num_total = len(quorum)
    
#     print(f"Attacker has {num_leaked} out of {num_total} required shares.")

#     if num_leaked == 0:
#         print("No shares were leaked.")
#         return

#     reconstructed_x = sum(leaked_shares["secret_x_i"].values()) % CURVE.field.n
#     reconstructed_Y = reconstructed_x * CURVE.g
    
#     print(f"The true aggregated public key is: Y_agg = ({real_Y_agg.x}, {real_Y_agg.y})")
#     print(f"Attacker's reconstructed public key: Y_recon = ({reconstructed_Y.x}, {reconstructed_Y.y})")

#     if reconstructed_Y == real_Y_agg:
#         print("🔥 SUCCESSFUL ATTACK: Attacker reconstructed the correct public key! System compromised.")
#     else:
#         print("🛡️ FAILED ATTACK: Reconstructed key is INCORRECT. System remains secure.")

# # --- Main execution block ---

# if __name__ == "__main__":
#     print("="*60)
#     print("=      Myst Architecture: Security Simulation         =")
#     print("="*60)
    
#     message_to_test = b"A Touch of Evil"
#     authorized_hosts = ["HOST_ALICE", "HOST_BOB"]

#     # --- SCENARIO 1: Standard operation with all honest ICs ---
#     print("\n\n******************* SCENARIO 1: ALL HONEST ICs *******************")
#     honest_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(100)]
#     quorum, Y_agg = run_dkpg_simulation(honest_quorum_def)
#     if quorum:
#         print("\n--- Testing Decryption with Honest Quorum ---")
#         run_decryption_scenario("HOST_ALICE", message_to_test, quorum, Y_agg)
        
#         print("\n--- Testing Signing with Honest Quorum ---")
#         run_signing_scenario("HOST_ALICE", message_to_test, quorum, Y_agg)


#     # --- SCENARIO 2: DKPG with a malicious Lying IC ---
#     print("\n\n******************* SCENARIO 2: DKPG WITH A LYING IC *******************")
#     lying_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(4)]
#     lying_quorum_def.append(LyingIC("IC_5", authorized_hosts))
#     run_dkpg_simulation(lying_quorum_def)


#     # --- SCENARIO 3: Unauthorized host trying to operate ---
#     print("\n\n******************* SCENARIO 3: UNAUTHORIZED HOST *******************")
#     if quorum: # Reuse the successful quorum from scenario 1
#         run_decryption_scenario("HOST_MALLORY", message_to_test, quorum, Y_agg)

 
#     # --- SCENARIO 4: Colluding ICs and secret leakage ---
#     print("\n\n******************* SCENARIO 4: COLLUDING ICs & SECRET LEAKAGE *******************")
#     colluding_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(3)]
#     colluding_quorum_def.append(ColludingIC("IC_4"))
#     colluding_quorum_def.append(ColludingIC("IC_5"))
    
#     quorum_c, Y_agg_c = run_dkpg_simulation(colluding_quorum_def)
#     if quorum_c:
#         attempt_secret_reconstruction(quorum_c, Y_agg_c)
    
    
#     # --- SCENARIO 5: Unauthorized host with colluding ICs ---
#     print("\n\n******************* SCENARIO 5: UNAUTHORIZED HOST w/ COLLUDING ICs *******************")
#     if quorum_c:
#         run_decryption_scenario("HOST_MALLORY", message_to_test, quorum_c, Y_agg_c)

import os
import hashlib
from functools import reduce # For XORing
import operator

# --- New PQC Imports ---
import oqs
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


from myst_simulation.host import Host
from myst_simulation.ic import MystProcessingIC
from myst_simulation.malicious_ic import LyingIC, ColludingIC, leaked_shares
from myst_simulation.protocols import (
    run_dkpg_simulation, 
    run_pqc_dkpg_simulation,
    run_pqc_distribute_secret
)
from myst_simulation.constants import CURVE

# --- File I/O Helper Functions ---

def create_dummy_file(filename, size_kb):
    print(f"Creating dummy file: {filename} ({size_kb} KB)")
    content = os.urandom(size_kb * 1024)
    with open(filename, 'wb') as f:
        f.write(content)

def load_document(filename) -> bytes:
    print(f"Loading document: {filename}")
    with open(filename, 'rb') as f:
        return f.read()

def save_document(filename, content: bytes):
    print(f"Saving document: {filename}")
    with open(filename, 'wb') as f:
        f.write(content)

def compare_files(file1, file2) -> bool:
    hash1 = hashlib.sha256(load_document(file1)).hexdigest()
    hash2 = hashlib.sha256(load_document(file2)).hexdigest()
    return hash1 == hash2

# --- Helper function for XORing ---
def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

# --- Original ElGamal Scenario Helpers ---

def run_decryption_scenario(host_id, message_bytes, quorum, pub_key, output_filename):
    host = Host(host_id, pub_key)
    decrypted_content = host.perform_distributed_decryption(message_bytes, quorum)
    print("\n--- Decryption Result ---")
    if decrypted_content:
        print(f"✅ SUCCESS: Protocol successful for '{host_id}'.")
        save_document(output_filename, decrypted_content)
    else:
        print(f"❌ FAILURE: Protocol failed for '{host_id}'.")
    print("-----------------------------------")

def run_signing_scenario(host_id, message_bytes, quorum, pub_key):
    host = Host(host_id, pub_key)
    signature = host.perform_distributed_signing(message_bytes, quorum)
    print("\n--- Signing Result ---")
    if signature:
        print(f"✅ SUCCESS: Generated a valid signature for '{host_id}'.")
    else:
        print(f"❌ FAILURE: Signature generation or verification failed for '{host_id}'.")
    print("-----------------------------------")

def attempt_secret_reconstruction(quorum, real_Y_agg):
    print("\n--- 🕵️ Attacker trying to reconstruct the full secret key from leaked shares ---")
    num_leaked = len(leaked_shares["secret_x_i"])
    num_total = len(quorum)
    print(f"Attacker has {num_leaked} out of {num_total} required shares.")
    if num_leaked == 0:
        print("No shares were leaked.")
        return
    reconstructed_x = sum(leaked_shares["secret_x_i"].values()) % CURVE.field.n
    reconstructed_Y = reconstructed_x * CURVE.g
    print(f"The true aggregated public key is: Y_agg = ({real_Y_agg.x}, {real_Y_agg.y})")
    print(f"Attacker's reconstructed public key: Y_recon = ({reconstructed_Y.x}, {reconstructed_Y.y})")
    if reconstructed_Y == real_Y_agg:
        print("🔥 SUCCESSFUL ATTACK: Attacker reconstructed the correct public key! System compromised.")
    else:
        print("🛡️ FAILED ATTACK: Reconstructed key is INCORRECT. System remains secure.")


# --- Main execution block ---

if __name__ == "__main__":
    print("="*60)
    print("=      Myst Architecture: Security Simulation         =")
    print("="*60)
    
    # --- Setup for ElGamal Scenarios ---
    DOC_ORIGINAL = "document.txt"
    DOC_DECRYPTED = "decrypted_document.txt"
    create_dummy_file(DOC_ORIGINAL, size_kb=100000)
    message_to_test_bytes = load_document(DOC_ORIGINAL)
    authorized_hosts = ["HOST_ALICE", "HOST_BOB"]

    # --- SCENARIO 1: Standard ElGamal operation ---
    print("\n\n******************* SCENARIO 1: ALL HONEST ICs (ElGamal) *******************")
    honest_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(5)]
    quorum, Y_agg = run_dkpg_simulation(honest_quorum_def)
    if quorum:
        print("\n--- Testing ElGamal Decryption with Honest Quorum ---")
        run_decryption_scenario("HOST_ALICE", message_to_test_bytes, quorum, Y_agg, DOC_DECRYPTED)
        if os.path.exists(DOC_DECRYPTED):
            if compare_files(DOC_ORIGINAL, DOC_DECRYPTED):
                print("✅ FILE VERIFICATION: Decrypted document matches original!")
            else:
                print("❌ FILE VERIFICATION: Decrypted document does NOT match original!")
            os.remove(DOC_DECRYPTED)
        print("\n--- Testing Schnorr Signing with Honest Quorum ---")
        run_signing_scenario("HOST_ALICE", message_to_test_bytes, quorum, Y_agg)

    # --- SCENARIO 2: ElGamal DKPG with a malicious Lying IC ---
    print("\n\n******************* SCENARIO 2: DKPG WITH A LYING IC (ElGamal) *******************")
    lying_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(4)]
    lying_quorum_def.append(LyingIC("IC_5", authorized_hosts))
    run_dkpg_simulation(lying_quorum_def)

    # --- SCENARIO 3: Unauthorized host (ElGamal) ---
    print("\n\n******************* SCENARIO 3: UNAUTHORIZED HOST (ElGamal) *******************")
    if quorum: 
        run_decryption_scenario("HOST_MALLORY", message_to_test_bytes, quorum, Y_agg, DOC_DECRYPTED)

    # --- SCENARIO 4: Colluding ICs and secret leakage (ElGamal) ---
    print("\n\n******************* SCENARIO 4: COLLUDING ICs & SECRET LEAKAGE (ElGamal) *******************")
    colluding_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(3)]
    colluding_quorum_def.append(ColludingIC("IC_4"))
    colluding_quorum_def.append(ColludingIC("IC_5"))
    quorum_c, Y_agg_c = run_dkpg_simulation(colluding_quorum_def)
    if quorum_c:
        attempt_secret_reconstruction(quorum_c, Y_agg_c)
    
    # --- SCENARIO 5: Unauthorized host with colluding ICs (ElGamal) ---
    print("\n\n******************* SCENARIO 5: UNAUTHORIZED HOST w/ COLLUDING ICs (ElGamal) *******************")
    if quorum_c:
        run_decryption_scenario("HOST_MALLORY", message_to_test_bytes, quorum_c, Y_agg_c, DOC_DECRYPTED)

    # --- NEW PQC SCENARIO ---
    print("\n\n******************* SCENARIO 6: PQC HOST-TO-QUORUM ENCRYPTION (Kyber) *******************")
    
    # 1. Create a Host and a Quorum
    pqc_host = Host(host_id="PQC_HOST")
    pqc_quorum = [MystProcessingIC(f"IC_{i+1}") for i in range(100)] # Quorum of 5
    
    # 2. Run the PQC "DKPG" (Each IC generates keys, Host collects public keys)
    all_pqc_keys = run_pqc_dkpg_simulation(pqc_quorum)
    
    # 3. Give the Host the list of IC public keys
    pqc_host.set_quorum_pqc_public_keys(all_pqc_keys)
    
    # 4. Generate a secret file key (e.g., for our 100MB file)
    K_aes_original = os.urandom(32) # 32-byte (256-bit) AES key
    print(f"\n[Main] Host generated a file key: {K_aes_original.hex()}")
    
    # 5. Run the protocol to distribute the file key to the quorum
    pqc_host.pqc_encrypt_and_distribute_file_key(K_aes_original, pqc_quorum)
    
    # 6. VERIFICATION (For simulation only)
    #    Retrieve the secret shares from the ICs and see if they
    #    recombine to form the original AES key.
    print("\n[Main] --- VERIFICATION ---")
    print("[Main] Retrieving shares from ICs to check reconstruction...")
    
    try:
        shares_from_ics = [ic.pqc_secret_share for ic in pqc_quorum]
        
        if None in shares_from_ics:
            print("[Main] ❌ VERIFICATION FAILED: One or more ICs did not receive a share.")
        else:
            # XOR all the shares back together
            reconstructed_key = reduce(_xor_bytes, shares_from_ics)
            print(f"[Main] Original key:     {K_aes_original.hex()}")
            print(f"[Main] Reconstructed key:  {reconstructed_key.hex()}")
            
            if K_aes_original == reconstructed_key:
                print("\n   >>> ✅ SUCCESS! <<<")
                print("   The secret file key was successfully distributed and reconstructed.")
            else:
                print("\n   >>> ❌ FAILURE! <<<")
                print("   The reconstructed key does not match the original.")
    except Exception as e:
        print(f"[Main] ❌ VERIFICATION FAILED with error: {e}")


    # --- Cleanup ---
    print(f"\nCleaning up {DOC_ORIGINAL}...")
    os.remove(DOC_ORIGINAL)