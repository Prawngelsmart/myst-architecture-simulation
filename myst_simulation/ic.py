# import secrets
# import hashlib
# from tinyec.ec import Point

# from .constants import CURVE

# def _serialize_point(point) -> bytes:
#     """Helper to convert an elliptic curve point to a consistent byte representation."""
#     return point.x.to_bytes(32, "big") + point.y.to_bytes(32, "big")

# class MystProcessingIC:
#     """
#     Simulates a single Myst Processing IC, including logic for DKPG, Decryption, and Signing.
#     """
#     def __init__(self, ic_id: str, authorized_hosts: list = None):
#         self.ic_id = ic_id
#         # --- DKPG State ---
#         self.x_i = None
#         self.Y_i = None
#         self.h_i = None
#         self.received_commitments = {}
#         self.received_public_shares = {}
        
#         # --- Signing State ---
#         self.prf_secret_s = secrets.token_bytes(32) # Secret s for the PRF
#         self.used_signing_indices = set() # To prevent nonce reuse attacks

#         # --- ACL ---
#         self.authorized_hosts = authorized_hosts if authorized_hosts is not None else []
#         print(f"[{self.ic_id}] Initialized. Authorized hosts: {self.authorized_hosts}")

#     def is_authorized(self, host_id: str) -> bool:
#         """Simulates the IC checking its internal ACL."""
#         is_auth = host_id in self.authorized_hosts
#         if not is_auth:
#             print(f"[{self.ic_id}] ❌ ACL DENIED: Host '{host_id}' is not authorized.")
#         return is_auth
    
#     # --- Helper for simulation/testing ---
#     def get_secret_share(self) -> int:
#         return self.x_i

#     # --- DKPG Methods ---
#     def generate_triplet(self):
#         """Executes Algorithm 4.1: TripletGen."""
#         self.x_i = secrets.randbelow(CURVE.field.n)
#         self.Y_i = self.x_i * CURVE.g
#         self.h_i = hashlib.sha256(_serialize_point(self.Y_i)).digest()
#         print(f"[{self.ic_id}] Triplet generated successfully.")

#     def get_commitment(self) -> bytes: return self.h_i
#     def get_public_share(self) -> tuple: return (self.Y_i.x, self.Y_i.y)

#     def verify_commitments(self) -> bool:
#         """Executes Algorithm 4.2: CommitVerify."""
#         for sender_id, Y_point_coords in self.received_public_shares.items():
#             commitment_h = self.received_commitments[sender_id]
#             Y_point = Point(CURVE, Y_point_coords[0], Y_point_coords[1])
#             if hashlib.sha256(_serialize_point(Y_point)).digest() != commitment_h:
#                 print(f"[{self.ic_id}] ❌ ERROR: Commitment verification failed for {sender_id}. MALICIOUS ACTIVITY DETECTED.")
#                 return False
#         print(f"[{self.ic_id}] ✅ Commitments verified successfully.")
#         return True

#     def aggregate_public_shares(self):
#         """Executes Algorithm 4.3: ShareAggr (for public keys)."""
#         aggregated_Y = self.Y_i
#         for _, Y_point_coords in self.received_public_shares.items():
#             Y_point = Point(CURVE, Y_point_coords[0], Y_point_coords[1])
#             aggregated_Y += Y_point
#         print(f"[{self.ic_id}] ✅ Public shares aggregated.")
#         return aggregated_Y
    
#     # --- Decryption Method ---
#     def distributed_decryption_share(self, c1_point: Point):
#         """Executes Algorithm 4.5: DecShare."""
#         neg_x_i = -self.x_i % CURVE.field.n
#         decryption_share_A_i = neg_x_i * c1_point
#         print(f"[{self.ic_id}] ACL PASSED: Computed decryption share A_i.")
#         return decryption_share_A_i

#     # --- RNG Method ---
#     def get_randomness_share(self) -> bytes:
#         """Generates and returns a random byte string."""
#         print(f"[{self.ic_id}] ACL PASSED: Generated random share.")
#         return secrets.token_bytes(32)

#     # --- Signing Methods ---
#     def get_caching_share(self, index_j: int) -> Point:
#         """Generates the nonce point R_ij for the signing caching phase."""
#         prf_input = self.prf_secret_s + index_j.to_bytes(8, 'big')
#         r_ij = int.from_bytes(hashlib.sha256(prf_input).digest(), 'big')
#         R_ij_point = r_ij * CURVE.g
#         print(f"[{self.ic_id}] ACL PASSED: Computed caching share R_ij for index {index_j}.")
#         return R_ij_point

#     def get_signing_share(self, message_hash: bytes, index_j: int, R_j_point: Point) -> int:
#         """Executes Algorithm 4.7: SigShare to generate a signature share."""
#         if index_j in self.used_signing_indices:
#             print(f"[{self.ic_id}] ❌ SIGNING FAILED: Index {index_j} has already been used.")
#             return None
#         epsilon_input = _serialize_point(R_j_point) + message_hash + index_j.to_bytes(8, 'big')
#         epsilon_j = int.from_bytes(hashlib.sha256(epsilon_input).digest(), 'big')
#         prf_input = self.prf_secret_s + index_j.to_bytes(8, 'big')
#         r_ij = int.from_bytes(hashlib.sha256(prf_input).digest(), 'big')
#         sigma_ij = (r_ij - self.x_i * epsilon_j) % CURVE.field.n
#         self.used_signing_indices.add(index_j)
#         print(f"[{self.ic_id}] ACL PASSED: Computed signing share σ_ij for index {index_j}.")
#         return sigma_ij

# --- New PQC Protocol Functions ---

import secrets
import hashlib
from tinyec.ec import Point

# --- New PQC Imports ---
import oqs
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

from .constants import CURVE

def _serialize_point(point) -> bytes:
    """Helper to convert an elliptic curve point to a consistent byte representation."""
    return point.x.to_bytes(32, "big") + point.y.to_bytes(32, "big")

class MystProcessingIC:
    """
    Simulates a single Myst Processing IC.
    Includes logic for the *OLD* ElGamal protocol and the *NEW* PQC protocol.
    """
    def __init__(self, ic_id: str, authorized_hosts: list = None):
        self.ic_id = ic_id
        
        # --- Original ElGamal State ---
        self.x_i = None
        self.Y_i = None
        self.h_i = None
        self.received_commitments = {}
        self.received_public_shares = {}
        self.prf_secret_s = secrets.token_bytes(32)
        self.used_signing_indices = set()
        self.authorized_hosts = authorized_hosts if authorized_hosts is not None else []

        # --- New PQC (Kyber) State ---
        self.pqc_kem = oqs.KeyEncapsulation("Kyber512")
        self.pqc_public_key = None
        # The private key is held internally by self.pqc_kem
        
        # This IC's share of the distributed secret (e.g., the AES file key)
        self.pqc_secret_share = None
        
        print(f"[{self.ic_id}] Initialized. Authorized hosts: {self.authorized_hosts}")

    # --- PQC Key Generation Methods ---
    
    def pqc_generate_keypair(self):
        """
        Generates this IC's individual PQC public/private key pair.
        The private key is stored inside the self.pqc_kem object.
        """
        print(f"[{self.ic_id}] Generating PQC (Kyber512) key pair...")
        self.pqc_public_key = self.pqc_kem.generate_keypair()
        print(f"[{self.ic_id}] PQC Public Key generated.")

    def get_pqc_public_key(self) -> bytes:
        """ Returns this IC's PQC public key. """
        return self.pqc_public_key

    def pqc_store_share(self, kyber_ciphertext: bytes, aes_encrypted_payload: bytes):
        """
        This is the core "receiver" logic for the IC.
        It uses its private key to decrypt the session key, then uses the
        session key to decrypt the secret share.
        """
        try:
            # 1. Use IC's private key to open the Kyber "locked box"
            #    This recovers the temporary AES session key.
            k_session = self.pqc_kem.decap_secret(kyber_ciphertext)
            
            # 2. Recreate the AES cipher to decrypt the payload
            iv = aes_encrypted_payload[:16] # Extract the 16-byte IV
            encrypted_share_data = aes_encrypted_payload[16:]
            
            cipher_aes = AES.new(k_session, AES.MODE_CBC, iv)
            
            # 3. Decrypt the share and unpad it
            padded_share = cipher_aes.decrypt(encrypted_share_data)
            self.pqc_secret_share = unpad(padded_share, AES.block_size)
            
            print(f"[{self.ic_id}] ✅ Securely received and stored its PQC share.")
            return True
        
        except Exception as e:
            print(f"[{self.ic_id}] ❌ DECAPSULATION FAILED! {e}")
            return False


    # --- Original ElGamal Methods (unchanged) ---

    def is_authorized(self, host_id: str) -> bool:
        is_auth = host_id in self.authorized_hosts
        if not is_auth:
            print(f"[{self.ic_id}] ❌ ACL DENIED: Host '{host_id}' is not authorized.")
        return is_auth
    
    def get_secret_share(self) -> int:
        return self.x_i

    def generate_triplet(self):
        self.x_i = secrets.randbelow(CURVE.field.n)
        self.Y_i = self.x_i * CURVE.g
        self.h_i = hashlib.sha256(_serialize_point(self.Y_i)).digest()
        print(f"[{self.ic_id}] Triplet generated successfully.")

    def get_commitment(self) -> bytes: return self.h_i
    def get_public_share(self) -> tuple: return (self.Y_i.x, self.Y_i.y)

    def verify_commitments(self) -> bool:
        for sender_id, Y_point_coords in self.received_public_shares.items():
            commitment_h = self.received_commitments[sender_id]
            Y_point = Point(CURVE, Y_point_coords[0], Y_point_coords[1])
            if hashlib.sha256(_serialize_point(Y_point)).digest() != commitment_h:
                print(f"[{self.ic_id}] ❌ ERROR: Commitment verification failed for {sender_id}. MALICIOUS ACTIVITY DETECTED.")
                return False
        print(f"[{self.ic_id}] ✅ Commitments verified successfully.")
        return True

    def aggregate_public_shares(self):
        aggregated_Y = self.Y_i
        for _, Y_point_coords in self.received_public_shares.items():
            Y_point = Point(CURVE, Y_point_coords[0], Y_point_coords[1])
            aggregated_Y += Y_point
        print(f"[{self.ic_id}] ✅ Public shares aggregated.")
        return aggregated_Y
    
    def distributed_decryption_share(self, c1_point: Point):
        neg_x_i = -self.x_i % CURVE.field.n
        decryption_share_A_i = neg_x_i * c1_point
        print(f"[{self.ic_id}] ACL PASSED: Computed decryption share A_i.")
        return decryption_share_A_i

    def get_randomness_share(self) -> bytes:
        print(f"[{self.ic_id}] ACL PASSED: Generated random share.")
        return secrets.token_bytes(32)

    def get_caching_share(self, index_j: int) -> Point:
        prf_input = self.prf_secret_s + index_j.to_bytes(8, 'big')
        r_ij = int.from_bytes(hashlib.sha256(prf_input).digest(), 'big')
        R_ij_point = r_ij * CURVE.g
        print(f"[{self.ic_id}] ACL PASSED: Computed caching share R_ij for index {index_j}.")
        return R_ij_point

    def get_signing_share(self, message_hash: bytes, index_j: int, R_j_point: Point) -> int:
        if index_j in self.used_signing_indices:
            print(f"[{self.ic_id}] ❌ SIGNING FAILED: Index {index_j} has already been used.")
            return None
        epsilon_input = _serialize_point(R_j_point) + message_hash + index_j.to_bytes(8, 'big')
        epsilon_j = int.from_bytes(hashlib.sha256(epsilon_input).digest(), 'big')
        prf_input = self.prf_secret_s + index_j.to_bytes(8, 'big')
        r_ij = int.from_bytes(hashlib.sha256(prf_input).digest(), 'big')
        sigma_ij = (r_ij - self.x_i * epsilon_j) % CURVE.field.n
        self.used_signing_indices.add(index_j)
        print(f"[{self.ic_id}] ACL PASSED: Computed signing share σ_ij for index {index_j}.")
        return sigma_ij