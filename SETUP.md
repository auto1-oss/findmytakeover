# Quick Setup

## First Time Setup

```bash
# 1. Add credentials to shell profile
cat >> ~/.zshrc << 'CREDS'
export ARTIFACTORY_USERNAME="your-username"
export ARTIFACTORY_PASSWORD="your-access-token"
CREDS

# 2. Reload shell
source ~/.zshrc

# 3. Configure pip
./setup_pip.sh

# 4. Install: dependencies through pip.conf, the package from this checkout
pip install -r requirements.txt && pip install --no-deps .

# 5. Verify
findmytakeover --help
```

## Usage

```bash
# Run with default config
findmytakeover

# Use custom config
findmytakeover -c myconfig.yaml

# Save results
findmytakeover -d results.json
```

## Cloud Setup

### AWS
```bash
aws configure
# Or use IAM roles on EC2
```

### Azure
```bash
az login
```

### GCP
```bash
gcloud auth application-default login
```

## Troubleshooting

```bash
# If a dependency is not found, re-run ./setup_pip.sh with ARTIFACTORY_USERNAME and
# ARTIFACTORY_PASSWORD set, then install again in a checkout of this repository.
```

## Publishing

```bash
export ARTIFACTORY_ACCESS_TOKEN="your-token"
make publish
```
