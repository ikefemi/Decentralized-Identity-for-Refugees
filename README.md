# 🛡️ AidID - Decentralized Identity for Refugees

> 🌍 **Empowering refugees with sovereign digital identity solutions**

AidID is a blockchain-based identity management system that provides refugees with secure, verifiable digital identities without relying on traditional government documents. Built on the Stacks blockchain using Clarity smart contracts.

## 📖 Overview

Refugees often face challenges in proving their identity due to lost or destroyed documents. AidID solves this by:

- 🔐 **Secure Identity Registration**: Biometric-based identity creation
- ✅ **Trusted Verification**: Network of approved verifiers (NGOs, UN agencies)
- 📄 **Document Attestation**: Cryptographic proof of important documents
- 🆘 **Emergency Recovery**: Guardian-based account recovery system
- 📊 **Reputation Scoring**: Trust-based system for enhanced verification
- 👥 **Emergency Contacts**: Secure family/friend contact management

## 🚀 Quick Start

### Prerequisites
- [Clarinet](https://github.com/hirosystems/clarinet) v3.4.0+
- [Node.js](https://nodejs.org/) v16+
- Stacks wallet for testing

### Installation

```bash
# Clone the repository
git clone https://github.com/your-username/Decentralized-Identity-for-Refugees.git
cd Decentralized-Identity-for-Refugees

# Install dependencies
npm install

# Check contract compilation
clarinet check

# Run tests
npm test
```

## 🎯 Core Features

### 👤 Identity Management

#### Register New Identity
```clarity
(contract-call? .AidID register-identity "John Doe" 0x1234...)
```
- Creates a new refugee identity with name and biometric hash
- Assigns initial reputation score
- Returns the identity principal

#### Verify Identity
```clarity
(contract-call? .AidID verify-identity 'SP1234...)
```
- Only approved verifiers can verify identities
- Increases reputation score by 25 points
- Marks identity as verified

### 🏛️ Verifier Network

#### Register Verifier Organization
```clarity
(contract-call? .AidID register-verifier "UNHCR Field Office")
```
- Only contract owner can register verifiers
- Creates trusted verification entity
- Tracks verification statistics

### 📋 Document Attestation

#### Submit Document
```clarity
(contract-call? .AidID submit-document-attestation 
  'SP1234... 
  0xabcd... 
  "passport" 
  u52560) ;; ~1 year expiry
```
- Verifiers can attest to document authenticity
- Documents have expiration dates
- Increases identity reputation by 15 points

### 🆘 Emergency & Recovery

#### Add Emergency Contact
```clarity
(contract-call? .AidID add-emergency-contact 
  'SP5678... 
  "Jane Smith" 
  "Sister")
```
- Store up to 5 emergency contacts
- Secure family connection records
- Timestamped additions

#### Guardian-Based Recovery
```clarity
;; Add guardian
(contract-call? .AidID add-recovery-guardian 'SP9999...)

;; Request recovery (by guardian)
(contract-call? .AidID request-identity-recovery 'SP1234... 'SP-NEW...)

;; Approve recovery (other guardians)
(contract-call? .AidID approve-recovery 'SP1234...)

;; Execute recovery (after delay)
(contract-call? .AidID execute-recovery 'SP1234...)
```
- Multi-signature recovery system
- Time-locked execution (1440 blocks ≈ 10 days)
- Requires minimum reputation (50 points)

## 🔍 Read-Only Functions

### Query Identity Information
```clarity
;; Get complete identity data
(contract-call? .AidID get-identity 'SP1234...)

;; Check contract statistics
(contract-call? .AidID get-contract-stats)

;; Verify document attestation
(contract-call? .AidID is-attestation-valid u123)

;; Check guardian status
(contract-call? .AidID is-guardian 'SP1234... 'SP5678...)
```

## 📊 Data Structures

### Identity Record
```clarity
{
  name: "string-ascii 64",
  biometric-hash: "buff 32",
  registration-block: uint,
  is-verified: bool,
  reputation-score: uint,
  emergency-contact-count: uint,
  is-active: bool
}
```

### Document Attestation
```clarity
{
  identity-id: principal,
  document-hash: "buff 32",
  document-type: "string-ascii 32",
  verifier-id: principal,
  attestation-block: uint,
  expiry-block: uint,
  is-valid: bool
}
```

## 🔒 Security Features

- **Access Control**: Role-based permissions for all operations
- **Reputation System**: Trust scoring prevents abuse
- **Time Locks**: Recovery operations have built-in delays
- **Multi-sig Recovery**: Requires multiple guardian approvals
- **Biometric Hashing**: Privacy-preserving identity storage
- **Document Expiry**: Time-bound attestations

## 🧪 Testing

```bash
# Run all tests
npm test

# Test specific functionality
clarinet console
```

The test suite covers:
- ✅ Identity registration and verification
- ✅ Verifier management
- ✅ Document attestation workflows  
- ✅ Emergency contact management
- ✅ Guardian-based recovery systems
- ✅ Reputation scoring logic
- ✅ Access control mechanisms

## 🌐 Deployment

### Local Deployment
```bash
# Start local blockchain
clarinet integrate

# Deploy to testnet
clarinet deployments apply --network testnet
```

### Mainnet Deployment
```bash
# Configure mainnet settings
clarinet deployments apply --network mainnet
```

## 🤝 Usage Scenarios

### For Refugees 👥
1. **Initial Registration**: Create identity with biometric data
2. **Get Verified**: Visit approved NGO/UN office for verification
3. **Add Documents**: Submit important document attestations
4. **Emergency Planning**: Add trusted contacts and guardians
5. **Access Services**: Use verified identity for aid, banking, etc.

### For Organizations 🏛️
1. **Become Verifier**: Get approved by contract administrator
2. **Verify Identities**: Confirm refugee identities in field
3. **Attest Documents**: Validate and timestamp critical documents
4. **Monitor Reputation**: Track trust scores for fraud prevention

### For Developers 👨‍💻
1. **Integration**: Connect services to AidID for identity verification
2. **Custom UI**: Build user-friendly interfaces for refugees
3. **Analytics**: Query blockchain data for insights and reporting
4. **Extensions**: Add custom verification criteria or document types

## 🎯 Error Codes

| Code | Error | Description |
|------|-------|-------------|
| u100 | `err-unauthorized` | Caller lacks required permissions |
| u101 | `err-not-found` | Requested resource doesn't exist |
| u102 | `err-already-exists` | Resource already registered |
| u103 | `err-invalid-data` | Invalid input parameters |
| u104 | `err-verification-failed` | Identity verification required |
| u105 | `err-insufficient-reputation` | Minimum reputation not met |
| u106 | `err-recovery-not-allowed` | Recovery conditions not satisfied |

## 📈 Roadmap

- [ ] 🌐 Multi-language support
- [ ] 📱 Mobile wallet integration
- [ ] 🤖 AI-powered fraud detection
- [ ] 🔗 Cross-chain identity bridges
- [ ] 📊 Advanced analytics dashboard
- [ ] 🎓 Educational resource portal

## 🤲 Contributing

We welcome contributions from developers, humanitarian organizations, and the refugee community. Please see our [Contributing Guidelines](CONTRIBUTING.md) for details.

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **UNHCR** for guidance on refugee identity challenges
- **Stacks Foundation** for blockchain infrastructure
- **Humanitarian organizations** worldwide for their invaluable input
- **The refugee community** for inspiring this solution

---

**🌟 "Every person deserves the right to prove who they are." 🌟**

For questions or support, please open an issue or contact our team at [support@aidid.org](mailto:support@aidid.org).
