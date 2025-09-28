Myst Architecture Simulation
This project is a Python-based simulation of the cryptographic protocols described in the research paper "A Touch of Evil: High-Assurance Cryptographic Hardware from Untrusted Components" (CCS '17).

It specifically models the behavior of the Processing ICs and the Remote Host to demonstrate the principles of distributed key generation and distributed decryption using multi-party computation.

Core Concepts Simulated
Distributed Key Pair Generation (DKPG): A quorum of ICs collectively generates a public key without any single IC ever knowing the full private key. This is secured using a commit-reveal scheme.

Distributed Decryption: The quorum of ICs uses their private key shares to collectively decrypt a message that was encrypted with the shared public key.

Project Structure
The project is organized into a modular Python package for clarity and extensibility:

myst_simulation/: The core Python package containing the simulation logic.

ic.py: Defines the MystProcessingIC class, simulating an honest hardware component.

host.py: Defines the Host class, simulating the client that requests cryptographic operations.

protocols.py: Orchestrates the interaction between the Host and ICs for each protocol (e.g., DKPG, Decryption).

constants.py: Stores shared constants, like the elliptic curve parameters.

main.py: The main script to run the simulations.

requirements.txt: Project dependencies.

Setup and Installation
Clone the repository:

git clone <your-repo-url>
cd myst-simulation-project

Create a virtual environment (recommended):

python -m venv venv
source venv/bin/activate  # On Windows, use `venv\Scripts\activate`

Install the required dependencies:

pip install -r requirements.txt

How to Run the Simulation
To run the simulations defined in main.py, simply execute the script from the root directory of the project:

python main.py

This will run the Distributed Key Pair Generation and Distributed Decryption simulations and print the step-by-step process and final verification to the console.