import secrets
import hashlib
from tinyec.ec import Point

from .constants import CURVE

def _serialize_point(point) -> bytes:
    """Helper to convert an elliptic curve point to a consistent byte representation."""
    return point.x.to_bytes(32, "big") + point.y.to_bytes(32, "big")

class MystProcessingIC:
    """
    Simulates a single Myst Processing IC.
    
    This class encapsulates the state and cryptographic operations for one IC
    participating in the distributed protocols.
    """
    def __init__(self, ic_id: str):
        self.ic_id = ic_id
        self.x_i = None  # Private key share (scalar)
        self.Y_i = None  # Public key share (EC Point)
        self.h_i = None  # Commitment to our public share

        self.received_commitments = {}
        self.received_public_shares = {}

    def generate_triplet(self):
        """Executes Algorithm 4.1: TripletGen."""
        self.x_i = secrets.randbelow(CURVE.field.n)
        self.Y_i = self.x_i * CURVE.g
        self.h_i = hashlib.sha256(_serialize_point(self.Y_i)).digest()
        print(f"[{self.ic_id}] Triplet generated successfully.")

    def get_commitment(self) -> bytes:
        """Returns the IC's commitment for the Commitment Exchange phase."""
        return self.h_i

    def get_public_share(self) -> tuple:
        """Returns the IC's public share for the Share Exchange phase."""
        return (self.Y_i.x, self.Y_i.y)

    def verify_commitments(self) -> bool:
        """Executes Algorithm 4.2: CommitVerify."""
        for sender_id, Y_point_coords in self.received_public_shares.items():
            commitment_h = self.received_commitments[sender_id]
            Y_point = Point(CURVE, Y_point_coords[0], Y_point_coords[1])
            
            if hashlib.sha256(_serialize_point(Y_point)).digest() != commitment_h:
                print(f"[{self.ic_id}] ❌ ERROR: Commitment verification failed for {sender_id}.")
                return False
        
        print(f"[{self.ic_id}] ✅ Commitments verified successfully.")
        return True

    def aggregate_public_shares(self):
        """Executes Algorithm 4.3: ShareAggr (for public keys)."""
        aggregated_Y = self.Y_i
        for sender_id, Y_point_coords in self.received_public_shares.items():
            Y_point = Point(CURVE, Y_point_coords[0], Y_point_coords[1])
            aggregated_Y += Y_point
        
        print(f"[{self.ic_id}] ✅ Public shares aggregated.")
        return aggregated_Y
        
    def distributed_decryption_share(self, c1_point: Point):
        """Executes Algorithm 4.5: DecShare."""
        neg_x_i = -self.x_i % CURVE.field.n
        decryption_share_A_i = neg_x_i * c1_point
        
        print(f"[{self.ic_id}] Computed decryption share A_i.")
        return decryption_share_A_i