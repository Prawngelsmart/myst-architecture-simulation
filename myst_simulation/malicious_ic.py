import secrets
from .ic import MystProcessingIC
from tinyec.ec import Point
from .constants import CURVE

leaked_shares = {
    "secret_x_i": {},
    "public_Y_i": {}
}

class LyingIC(MystProcessingIC):
    def __init__(self, ic_id: str, authorized_hosts: list = None):
        super().__init__(ic_id, authorized_hosts)
        print(f"[{self.ic_id}] 😈 Initialized as a LYING IC.")

    def get_public_share(self) -> tuple:
        fake_x_i = secrets.randbelow(CURVE.field.n)
        fake_Y_i = fake_x_i * CURVE.g
        print(f"[{self.ic_id}] 😈 Sending FAKE public share, which won't match my commitment.")
        return (fake_Y_i.x, fake_Y_i.y)


class ColludingIC(MystProcessingIC):
    def __init__(self, ic_id: str):
        malicious_acl = ["HOST_ALICE", "HOST_BOB", "HOST_MALLORY"]
        super().__init__(ic_id, malicious_acl)
        print(f"[{self.ic_id}] 😈 Initialized as a COLLUDING/LEAKING IC.")
        
    def generate_triplet(self):
        super().generate_triplet()
        leaked_shares["secret_x_i"][self.ic_id] = self.x_i
        leaked_shares["public_Y_i"][self.ic_id] = self.Y_i
        print(f"[{self.ic_id}] 😈 Leaked my secret share x_i to the attacker!")