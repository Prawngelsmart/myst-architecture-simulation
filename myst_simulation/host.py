import secrets
import hashlib
from tinyec.ec import Point
from .protocols import (
    broadcast_and_gather_decryption_shares,
    broadcast_and_gather_rng_shares,
    broadcast_and_gather_caching_shares,
    broadcast_and_gather_signing_shares
)
from .ic import _serialize_point
from .constants import CURVE

class Host:
    """
    Simulates the Remote Host that interacts with the Myst device.
    """
    def __init__(self, host_id: str, aggregated_public_key: Point):
        self.host_id = host_id
        self.Y_agg = aggregated_public_key
        self.message_point_M = None
        if aggregated_public_key:
            print(f"[Host '{self.host_id}'] Initialized with aggregated public key.")
        else:
            print(f"[Host '{self.id}'] Initialized without a public key.")

    def _map_message_to_point(self, message: bytes) -> Point:
        """Maps a message to an elliptic curve point by hashing it."""
        hash_as_int = int.from_bytes(hashlib.sha256(message).digest(), 'big')
        scalar = (hash_as_int % (CURVE.field.n - 1)) + 1
        return scalar * CURVE.g

    # --- Decryption Flow ---
    def perform_distributed_decryption(self, message: bytes, quorum: list) -> bool:
        """Manages the end-to-end distributed decryption process."""
        print(f"\n--- 🚀 Host '{self.host_id}' starting decryption for message: '{message.decode()}' ---\n")
        c1, c2 = self.encrypt(message)
        decryption_shares = broadcast_and_gather_decryption_shares(self.host_id, c1, quorum)
        if None in decryption_shares:
            print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all required decryption shares. Operation aborted.")
            return False
        recovered_point = self.aggregate_decryption(c2, decryption_shares)
        return recovered_point == self.message_point_M

    def encrypt(self, message: bytes) -> tuple:
        """Executes Algorithm 4.4: ElGamal Encryption."""
        print(f"[Host '{self.host_id}'] Encrypting message...")
        self.message_point_M = self._map_message_to_point(message)
        r = secrets.randbelow(CURVE.field.n)
        c1 = r * CURVE.g
        c2 = self.message_point_M + (r * self.Y_agg)
        print(f"[Host '{self.host_id}'] Encryption complete.")
        return (c1, c2)

    def aggregate_decryption(self, c2_point: Point, shares: list) -> Point:
        """Executes Algorithm 4.6: AggrDec."""
        aggregated_D = shares[0]
        for share_A_i in shares[1:]: aggregated_D += share_A_i
        recovered_message_point_M = c2_point + aggregated_D
        print(f"[Host '{self.host_id}'] ✅ Decryption shares aggregated.")
        return recovered_message_point_M
    
    # --- RNG Flow ---
    def perform_distributed_rng(self, quorum: list) -> bytes:
        """Manages the distributed random number generation process."""
        print(f"\n--- 🚀 Host '{self.host_id}' starting distributed RNG ---\n")
        shares = broadcast_and_gather_rng_shares(self.host_id, quorum)
        if None in shares:
            print(f"[Host '{self.host_id}'] ❌ ERROR: Did not receive all RNG shares.")
            return None
        
        combined_hash = hashlib.sha256()
        for share in shares:
            combined_hash.update(share)
        return combined_hash.digest()

    # --- Signing Flow ---
    def perform_distributed_signing(self, message: bytes, quorum: list) -> tuple:
        """Manages the end-to-end distributed signing process (Figures 4 & 5)."""
        print(f"\n--- 🚀 Host '{self.host_id}' starting distributed signing for message: '{message.decode()}' ---\n")
        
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
        """Verifies the aggregated Schnorr-like signature."""
        print(f"\n--- Host '{self.host_id}' verifying signature ---")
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