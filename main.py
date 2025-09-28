from myst_simulation.protocols import run_decryption_simulation

if __name__ == "__main__":
    """
    This is the main entry point for running the Myst simulations.
    """
    print("============================================================")
    print("=      Running Myst Architecture Simulation                =")
    print("============================================================")

    # Run the full decryption simulation for a quorum of 3 ICs
    run_decryption_simulation(quorum_size=3, message=b"A Touch of Evil")
    
    # Run the simulation for a quorum of 5 ICs
    run_decryption_simulation(quorum_size=5, message=b"High-Assurance Hardware")

    print("\n============================================================")
    print("=                Simulation Complete                       =")
    print("============================================================")