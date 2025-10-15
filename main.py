from myst_simulation.host import Host
from myst_simulation.ic import MystProcessingIC
from myst_simulation.malicious_ic import LyingIC, ColludingIC, leaked_shares
from myst_simulation.protocols import run_dkpg_simulation
from myst_simulation.constants import CURVE

# --- Helper functions for scenarios ---

def run_decryption_scenario(host_id, message, quorum, pub_key):
    host = Host(host_id, pub_key)
    success = host.perform_distributed_decryption(message, quorum)
    print("\n--- Decryption Result ---")
    if success:
        print(f"✅ SUCCESS: Message was correctly decrypted for '{host_id}'.")
    else:
        print(f"❌ FAILURE: Message was NOT correctly decrypted for '{host_id}'.")
    print("-----------------------------------")

def run_signing_scenario(host_id, message, quorum, pub_key):
    """Helper function to run a full signing scenario for a given host."""
    host = Host(host_id, pub_key)
    signature = host.perform_distributed_signing(message, quorum)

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
    
    message_to_test = b"A Touch of Evil"
    authorized_hosts = ["HOST_ALICE", "HOST_BOB"]

    # --- SCENARIO 1: Standard operation with all honest ICs ---
    print("\n\n******************* SCENARIO 1: ALL HONEST ICs *******************")
    honest_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(5)]
    quorum, Y_agg = run_dkpg_simulation(honest_quorum_def)
    if quorum:
        print("\n--- Testing Decryption with Honest Quorum ---")
        run_decryption_scenario("HOST_ALICE", message_to_test, quorum, Y_agg)
        
        print("\n--- Testing Signing with Honest Quorum ---")
        run_signing_scenario("HOST_ALICE", message_to_test, quorum, Y_agg)


    # --- SCENARIO 2: DKPG with a malicious Lying IC ---
    print("\n\n******************* SCENARIO 2: DKPG WITH A LYING IC *******************")
    lying_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(4)]
    lying_quorum_def.append(LyingIC("IC_5", authorized_hosts))
    run_dkpg_simulation(lying_quorum_def)


    # --- SCENARIO 3: Unauthorized host trying to operate ---
    print("\n\n******************* SCENARIO 3: UNAUTHORIZED HOST *******************")
    if quorum: # Reuse the successful quorum from scenario 1
        run_decryption_scenario("HOST_MALLORY", message_to_test, quorum, Y_agg)


    # --- SCENARIO 4: Colluding ICs and secret leakage ---
    print("\n\n******************* SCENARIO 4: COLLUDING ICs & SECRET LEAKAGE *******************")
    colluding_quorum_def = [MystProcessingIC(f"IC_{i+1}", authorized_hosts) for i in range(3)]
    colluding_quorum_def.append(ColludingIC("IC_4"))
    colluding_quorum_def.append(ColludingIC("IC_5"))
    
    quorum_c, Y_agg_c = run_dkpg_simulation(colluding_quorum_def)
    if quorum_c:
        attempt_secret_reconstruction(quorum_c, Y_agg_c)
    
    
    # --- SCENARIO 5: Unauthorized host with colluding ICs ---
    print("\n\n******************* SCENARIO 5: UNAUTHORIZED HOST w/ COLLUDING ICs *******************")
    if quorum_c:
        run_decryption_scenario("HOST_MALLORY", message_to_test, quorum_c, Y_agg_c)