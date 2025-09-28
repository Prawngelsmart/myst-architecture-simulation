import secrets
import hashlib
from tinyec.ec import Point

from .constants import CURVE

class Host:
    """
    Simulates the Remote Host that interacts with the Myst device.
    """
    def __init__(self, aggregated_public_key: Point):
        self.Y_agg = aggregated_public_key
        self.message_point_M = None # To store the original message as a point
        print("[Host] Initialized with aggregated public key.")
        
    def _map_message_to_point(self, message: bytes) -> Point:
        """Maps a message to an elliptic curve point."""
        hash_as_int = int.from_bytes(hashlib.sha256(message).digest(), 'big')
        scalar = (hash_as_int % (CURVE.field.n - 1)) + 1
        return scalar * CURVE.g
    
    # def _map_point_to_message(self, point: Point) -> bytes:
    #     """Maps an elliptic curve point back to a message."""
    #     # This is a placeholder for the actual mapping logic.
    #     # In practice, this would require a reversible mapping.
    #     raise NotImplementedError("Mapping point back to message is not implemented.")

    def encrypt(self, message: bytes) -> tuple:
        """Executes Algorithm 4.4: ElGamal Encryption."""
        print(f"[Host] Encrypting message: '{message.decode()}'")
        self.message_point_M = self._map_message_to_point(message)
        
        r = secrets.randbelow(CURVE.field.n)
        c1 = r * CURVE.g
        c2 = self.message_point_M + (r * self.Y_agg)
        
        print("[Host] Encryption complete. Generated ciphertext (C1, C2).")
        return (c1, c2)

    def aggregate_decryption(self, c2_point: Point, shares: list) -> Point:
        """Executes Algorithm 4.6: AggrDec."""
        aggregated_D = shares[0]
        for share_A_i in shares[1:]:
            aggregated_D += share_A_i
            
        recovered_message_point_M = c2_point + aggregated_D
        
        print("[Host] ✅ Decryption shares aggregated. Recovered message point.")
        return recovered_message_point_M