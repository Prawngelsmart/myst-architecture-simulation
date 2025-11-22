# import secrets
# import hashlib
# from tinyec.ec import Point
# from .protocols import (
#     broadcast_and_gather_decryption_shares,
#     broadcast_and_gather_rng_shares,
#     broadcast_and_gather_caching_shares,
#     broadcast_and_gather_signing_shares
# )
# from .ic import _serialize_point
# from .constants import CURVE

# class Host:
#     """
#     Simulates the Remote Host that interacts with the Myst device.
#     """
#     def __init__(self, host_id: str, aggregated_public_key: Point):
#         self.host_id = host_id
#         self.Y_agg = aggregated_public_key
#         self.message_point_M = None
#         if aggregated_public_key:
#             print(f"[Host '{self.host_id}'] Initialized with aggregated public key.")
#         else:
#             print(f"[Host '{self.id}'] Initialized without a public key.")

#     def _map_message_to_point(self, message: bytes) -> Point:
#         """Maps a message to an elliptic curve point by hashing it."""
#         hash_as_int = int.from_bytes(hashlib.sha256(message).digest(), 'big')
#         scalar = (hash_as_int % (CURVE.field.n - 1)) + 1
#         return scalar * CURVE.g

#     # --- Decryption Flow ---
#     def perform_distributed_decryption(self, message: bytes, quorum: list) -> bool:
#         """Manages the end-to-end distributed decryption process."""
#         print(f"\n--- 🚀 Host '{self.host_id}' starting decryption for message: '{message.decode()}' ---\n")
#         c1, c2 = self.encrypt(message)
#         decryption_shares = broadcast_and_gather_decryption_shares(self.host_id, c1, quorum)
#         if None in decryption_shares:
#             print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all required decryption shares. Operation aborted.")
#             return False
#         recovered_point = self.aggregate_decryption(c2, decryption_shares)
#         return recovered_point == self.message_point_M

#     def encrypt(self, message: bytes) -> tuple:
#         """Executes Algorithm 4.4: ElGamal Encryption."""
#         print(f"[Host '{self.host_id}'] Encrypting message...")
#         self.message_point_M = self._map_message_to_point(message)
#         r = secrets.randbelow(CURVE.field.n)
#         c1 = r * CURVE.g
#         c2 = self.message_point_M + (r * self.Y_agg)
#         print(f"[Host '{self.host_id}'] Encryption complete.")
#         return (c1, c2)

#     def aggregate_decryption(self, c2_point: Point, shares: list) -> Point:
#         """Executes Algorithm 4.6: AggrDec."""
#         aggregated_D = shares[0]
#         for share_A_i in shares[1:]: aggregated_D += share_A_i
#         recovered_message_point_M = c2_point + aggregated_D
#         print(f"[Host '{self.host_id}'] ✅ Decryption shares aggregated.")
#         return recovered_message_point_M
    
#     # --- RNG Flow ---
#     def perform_distributed_rng(self, quorum: list) -> bytes:
#         """Manages the distributed random number generation process."""
#         print(f"\n--- 🚀 Host '{self.host_id}' starting distributed RNG ---\n")
#         shares = broadcast_and_gather_rng_shares(self.host_id, quorum)
#         if None in shares:
#             print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all RNG shares.")
#             return None
        
#         combined_hash = hashlib.sha256()
#         for share in shares:
#             combined_hash.update(share)
#         return combined_hash.digest()

#     # --- Signing Flow ---
#     def perform_distributed_signing(self, message: bytes, quorum: list) -> tuple:
#         """Manages the end-to-end distributed signing process (Figures 4 & 5)."""
#         print(f"\n--- 🚀 Host '{self.host_id}' starting distributed signing for message: '{message.decode()}' ---\n")
        
#         print(f"--- Host '{self.host_id}' running Caching Phase ---")
#         index_j = secrets.randbits(32) 
#         caching_shares = broadcast_and_gather_caching_shares(self.host_id, index_j, quorum)
#         if None in caching_shares:
#             print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all caching shares.")
#             return None
        
#         R_j_point = caching_shares[0]
#         for share in caching_shares[1:]: R_j_point += share
#         print(f"[Host '{self.host_id}'] ✅ Caching shares aggregated into R_j.")

#         print(f"\n--- Host '{self.host_id}' running Signing Phase ---")
#         message_hash = hashlib.sha256(message).digest()
#         signing_shares = broadcast_and_gather_signing_shares(self.host_id, message_hash, index_j, R_j_point, quorum)
#         if None in signing_shares:
#             print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all signing shares.")
#             return None

#         sigma_j = sum(signing_shares) % CURVE.field.n
#         epsilon_input = _serialize_point(R_j_point) + message_hash + index_j.to_bytes(8, 'big')
#         epsilon_j = int.from_bytes(hashlib.sha256(epsilon_input).digest(), 'big')

#         signature = (sigma_j, epsilon_j)
#         print(f"[Host '{self.host_id}'] ✅ Signing shares aggregated. Final signature created.")

#         if self.verify_signature(message, signature, R_j_point, index_j):
#             return signature
#         return None

#     def verify_signature(self, message: bytes, signature: tuple, R_point: Point, index_j: int) -> bool:
#         """Verifies the aggregated Schnorr-like signature."""
#         print(f"\n--- Host '{self.host_id}' verifying signature ---")
#         sigma, epsilon = signature
#         message_hash = hashlib.sha256(message).digest()

#         left_side = sigma * CURVE.g + epsilon * self.Y_agg
        
#         epsilon_input = _serialize_point(left_side) + message_hash + index_j.to_bytes(8, 'big')
#         recomputed_epsilon = int.from_bytes(hashlib.sha256(epsilon_input).digest(), 'big')

#         if left_side == R_point and epsilon == recomputed_epsilon:
#             print(f"[Host '{self.host_id}'] ✅ Signature is valid!")
#             return True
#         else:
#             print(f"[Host '{self.host_id}'] ❌ SIGNATURE INVALID!")
#             return False



import secrets
import hashlib
from tinyec.ec import Point
import os # For os.urandom

# --- New PQC Imports ---
import oqs
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from .protocols import (
    broadcast_and_gather_decryption_shares,
    broadcast_and_gather_rng_shares,
    broadcast_and_gather_caching_shares,
    broadcast_and_gather_signing_shares,
    # --- New PQC Protocol Function ---
    run_pqc_distribute_secret 
)
from .ic import _serialize_point
from .constants import CURVE

class Host:
    """
    Simulates the Remote Host.
    Supports *OLD* ElGamal flows and *NEW* PQC flows.
    """
    def __init__(self, host_id: str, aggregated_public_key: Point = None):
        self.host_id = host_id
        
        # --- Original ElGamal State ---
        self.Y_agg = aggregated_public_key
        self.message_point_M = None
        
        # --- New PQC State ---
        # Stores the public keys of all ICs in a quorum
        self.quorum_pqc_public_keys = {}

        print(f"[Host '{self.host_id}'] Initialized.")

    def _map_message_to_point(self, message: bytes) -> Point:
        hash_as_int = int.from_bytes(hashlib.sha256(message).digest(), 'big')
        scalar = (hash_as_int % (CURVE.field.n - 1)) + 1
        return scalar * CURVE.g

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        """ Helper to XOR two byte strings """
        return bytes(x ^ y for x, y in zip(a, b))

    # --- New PQC Host-to-Quorum Encryption Flow ---
    
    def set_quorum_pqc_public_keys(self, keys_dict: dict):
        """ Stores the list of PQC public keys for the quorum. """
        self.quorum_pqc_public_keys = keys_dict
        print(f"[Host '{self.host_id}'] Stored {len(keys_dict)} PQC public keys.")

    def pqc_encrypt_and_distribute_file_key(self, file_key: bytes, quorum: list):
        """
        Main Host logic for PQC hybrid encryption.
        1. Splits the file_key into n shares.
        2. Securely sends each share to an IC using PQC.
        """
        print(f"\n--- 🚀 Host '{self.host_id}' starting PQC distribution of file key... ---")
        
        # 1. Split the secret (file_key) into n shares using XOR
        num_ics = len(quorum)
        shares = []
        temp_secret = file_key
        
        print(f"[Host '{self.host_id}'] Splitting secret into {num_ics} shares...")
        for _ in range(num_ics - 1):
            random_share = os.urandom(32) # Kyber secrets are 32 bytes
            shares.append(random_share)
            temp_secret = self._xor_bytes(temp_secret, random_share)
        
        # The last share makes the XOR sum equal the original secret
        shares.append(temp_secret) 
        print(f"[Host '{self.host_id}'] Secret split successfully.")

        # 2. Securely distribute each share
        # We call the protocol function to do the heavy lifting
        success = run_pqc_distribute_secret(self, shares, quorum)
        
        if success:
            print(f"[Host '{self.host_id}'] ✅ Successfully distributed all file key shares.")
        else:
            print(f"[Host '{self.host_id}'] ❌ FAILED to distribute file key shares.")
        return success


    # --- Original ElGamal Methods (unchanged) ---

    def perform_distributed_decryption(self, message: bytes, quorum: list) -> bytes | None:
        print(f"\n--- 🚀 Host '{self.host_id}' starting ELGAMAL decryption for message... ---\n")
        c1, c2 = self.encrypt(message)
        decryption_shares = broadcast_and_gather_decryption_shares(self.host_id, c1, quorum)
        if None in decryption_shares:
            print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all required ELGAMAL decryption shares.")
            return None
        recovered_point = self.aggregate_decryption(c2, decryption_shares)
        if recovered_point == self.message_point_M:
            return message
        else:
            return None

    def encrypt(self, message: bytes) -> tuple:
        print(f"[Host '{self.host_id}'] ELGAMAL Encrypting message...")
        self.message_point_M = self._map_message_to_point(message)
        r = secrets.randbelow(CURVE.field.n)
        c1 = r * CURVE.g
        c2 = self.message_point_M + (r * self.Y_agg)
        print(f"[Host '{self.host_id}'] ELGAMAL Encryption complete.")
        return (c1, c2)

    def aggregate_decryption(self, c2_point: Point, shares: list) -> Point:
        aggregated_D = shares[0]
        for share_A_i in shares[1:]: aggregated_D += share_A_i
        recovered_message_point_M = c2_point + aggregated_D
        print(f"[Host '{self.host_id}'] ✅ ELGAMAL Decryption shares aggregated.")
        return recovered_message_point_M
    
    def perform_distributed_signing(self, message: bytes, quorum: list) -> tuple:
        print(f"\n--- 🚀 Host '{self.host_id}' starting SCHNORR distributed signing... ---\n")
        print(f"--- Host '{self.host_id}' running Caching Phase ---")
        index_j = secrets.randbits(32) 
        caching_shares = broadcast_and_gather_caching_shares(self.host_id, index_j, quorum)
        if None in caching_shares:
            print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all caching shares.")
            return None
        R_j_point = caching_shares[0]
        for share in caching_shares[1:]: R_j_point += share
        print(f"[Host '{self.host_id}'] ✅ Caching shares aggregated into R_j.")
        print(f"\n--- Host '{self.host_id}' running Signing Phase ---")
        message_hash = hashlib.sha256(message).digest()
        signing_shares = broadcast_and_gather_signing_shares(self.host_id, message_hash, index_j, R_j_point, quorum)
        if None in signing_shares:
            print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all signing shares.")
            return None
        sigma_j = sum(signing_shares) % CURVE.field.n
        epsilon_input = _serialize_point(R_j_point) + message_hash + index_j.to_bytes(8, 'big')
        epsilon_j = int.from_bytes(hashlib.sha256(epsilon_input).digest(), 'big')
        signature = (sigma_j, epsilon_j)
        print(f"[Host '{self.host_id}'] ✅ Signing shares aggregated. Final signature created.")
        if self.verify_signature(message, signature, R_j_point, index_j):
            return signature
        return None

    def verify_signature(self, message: bytes, signature: tuple, R_point: Point, index_j: int) -> bool:
        print(f"\n--- Host '{self.host_id}' verifying SCHNORR signature ---")
        sigma, epsilon = signature
        message_hash = hashlib.sha256(message).digest()
        left_side = sigma * CURVE.g + epsilon * self.Y_agg
        epsilon_input = _serialize_point(left_side) + message_hash + index_j.to_bytes(8, 'big')
        recomputed_epsilon = int.from_bytes(hashlib.sha256(epsilon_input).digest(), 'big')
        if left_side == R_point and epsilon == recomputed_epsilon:
            print(f"[Host '{self.host_id}'] ✅ Signature is valid!")
            return True
        else:
            print(f"[Host '{self.host_id}'] ❌ SIGNATURE INVALID!")
            return False