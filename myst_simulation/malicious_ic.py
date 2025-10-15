import secrets
from .ic import MystProcessingIC
from tinyec.ec import Point
from .constants import CURVE

# This dictionary simulates the attacker's shared knowledge pool.
# All instances of ColludingIC will write their secrets here.
leaked_shares = {
    "secret_x_i": {},
    "public_Y_i": {}
}

class LyingIC(MystProcessingIC):
    """
    😈 A malicious IC that passes the commitment phase but then sends a
    different, fake public share to try and bias the final key.
    This simulates a specific protocol attack.
    """
    def __init__(self, ic_id: str, authorized_hosts: list = None):
        super().__init__(ic_id, authorized_hosts)
        print(f"[{self.ic_id}] 😈 Initialized as a LYING IC.")

    def get_public_share(self) -> tuple:
        """
        Overrides the honest method to return a FAKE public share that
        does not match the commitment (h_i) generated earlier.
        """
        fake_x_i = secrets.randbelow(CURVE.field.n)
        fake_Y_i = fake_x_i * CURVE.g
        print(f"[{self.ic_id}] 😈 Sending FAKE public share, which won't match my commitment.")
        return (fake_Y_i.x, fake_Y_i.y)


class ColludingIC(MystProcessingIC):
    """
    😈 A malicious IC that correctly follows the protocol but leaks its
    private key share. It also has a different ACL to test access control.
    """
    def __init__(self, ic_id: str):
        # This IC has a malicious ACL that includes an unauthorized host.
        malicious_acl = ["HOST_ALICE", "HOST_BOB", "HOST_MALLORY"]
        super().__init__(ic_id, malicious_acl)
        print(f"[{self.ic_id}] 😈 Initialized as a COLLUDING/LEAKING IC.")
        
    def generate_triplet(self):
        """
        Overrides the triplet generation to leak the private share `x_i`
        to the attacker's shared knowledge pool immediately after creating it.
        """
        super().generate_triplet() # Perform the honest generation
        leaked_shares["secret_x_i"][self.ic_id] = self.x_i
        leaked_shares["public_Y_i"][self.ic_id] = self.Y_i
        print(f"[{self.ic_id}] 😈 Leaked my secret share x_i to the attacker!")