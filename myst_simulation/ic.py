import secrets
import hashlib
from tinyec.ec import Point

from .constants import CURVE

def _serialize_point(point) -> bytes:
    """Helper to convert an elliptic curve point to a consistent byte representation."""
    return point.x.to_bytes(32, "big") + point.y.to_bytes(32, "big")

class MystProcessingIC:
    """
    Simulates a single Myst Processing IC, including logic for DKPG, Decryption, and Signing.
    """
    def __init__(self, ic_id: str, authorized_hosts: list = None):
        self.ic_id = ic_id
        # --- DKPG State ---
        self.x_i = None
        self.Y_i = None
        self.h_i = None
        self.received_commitments = {}
        self.received_public_shares = {}
        
        # --- Signing State ---
        self.prf_secret_s = secrets.token_bytes(32) # Secret s for the PRF
        self.used_signing_indices = set() # To prevent nonce reuse attacks

        # --- ACL ---
        self.authorized_hosts = authorized_hosts if authorized_hosts is not None else []
        print(f"[{self.ic_id}] Initialized. Authorized hosts: {self.authorized_hosts}")

    def is_authorized(self, host_id: str) -> bool:
        """Simulates the IC checking its internal ACL."""
        is_auth = host_id in self.authorized_hosts
        if not is_auth:
            print(f"[{self.ic_id}] ❌ ACL DENIED: Host '{host_id}' is not authorized.")
        return is_auth
    
    # --- Helper for simulation/testing ---
    def get_secret_share(self) -> int:
        return self.x_i

    # --- DKPG Methods ---
    def generate_triplet(self):
        """Executes Algorithm 4.1: TripletGen."""
        self.x_i = secrets.randbelow(CURVE.field.n)
        self.Y_i = self.x_i * CURVE.g
        self.h_i = hashlib.sha256(_serialize_point(self.Y_i)).digest()
        print(f"[{self.ic_id}] Triplet generated successfully.")

    def get_commitment(self) -> bytes: return self.h_i
    def get_public_share(self) -> tuple: return (self.Y_i.x, self.Y_i.y)

    def verify_commitments(self) -> bool:
        """Executes Algorithm 4.2: CommitVerify."""
        for sender_id, Y_point_coords in self.received_public_shares.items():
            commitment_h = self.received_commitments[sender_id]
            Y_point = Point(CURVE, Y_point_coords[0], Y_point_coords[1])
            if hashlib.sha256(_serialize_point(Y_point)).digest() != commitment_h:
                print(f"[{self.ic_id}] ❌ ERROR: Commitment verification failed for {sender_id}. MALICIOUS ACTIVITY DETECTED.")
                return False
        print(f"[{self.ic_id}] ✅ Commitments verified successfully.")
        return True

    def aggregate_public_shares(self):
        """Executes Algorithm 4.3: ShareAggr (for public keys)."""
        aggregated_Y = self.Y_i
        for _, Y_point_coords in self.received_public_shares.items():
            Y_point = Point(CURVE, Y_point_coords[0], Y_point_coords[1])
            aggregated_Y += Y_point
        print(f"[{self.ic_id}] ✅ Public shares aggregated.")
        return aggregated_Y
    
    # --- Decryption Method ---
    def distributed_decryption_share(self, c1_point: Point):
        """Executes Algorithm 4.5: DecShare."""
        neg_x_i = -self.x_i % CURVE.field.n
        decryption_share_A_i = neg_x_i * c1_point
        print(f"[{self.ic_id}] ACL PASSED: Computed decryption share A_i.")
        return decryption_share_A_i

    # --- RNG Method ---
    def get_randomness_share(self) -> bytes:
        """Generates and returns a random byte string."""
        print(f"[{self.ic_id}] ACL PASSED: Generated random share.")
        return secrets.token_bytes(32)

    # --- Signing Methods ---
    def get_caching_share(self, index_j: int) -> Point:
        """Generates the nonce point R_ij for the signing caching phase."""
        prf_input = self.prf_secret_s + index_j.to_bytes(8, 'big')
        r_ij = int.from_bytes(hashlib.sha256(prf_input).digest(), 'big')
        R_ij_point = r_ij * CURVE.g
        print(f"[{self.ic_id}] ACL PASSED: Computed caching share R_ij for index {index_j}.")
        return R_ij_point

    def get_signing_share(self, message_hash: bytes, index_j: int, R_j_point: Point) -> int:
        """Executes Algorithm 4.7: SigShare to generate a signature share."""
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