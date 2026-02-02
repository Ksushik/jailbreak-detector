# Releasing to Maven Central

This document describes how to publish new releases to Maven Central.

## Prerequisites

1. **Sonatype Account**: Register at https://central.sonatype.org/
2. **GPG Key**: For signing artifacts
3. **Maven Settings**: Configure credentials

## Setup

### 1. GPG Key Setup

```bash
# Generate key
gpg --full-generate-key

# List keys
gpg --list-keys

# Export public key to keyserver
gpg --keyserver keyserver.ubuntu.com --send-keys YOUR_KEY_ID
```

### 2. Maven Settings

Add to `~/.m2/settings.xml`:

```xml
<settings>
  <servers>
    <server>
      <id>central</id>
      <username>YOUR_SONATYPE_USERNAME</username>
      <password>YOUR_SONATYPE_TOKEN</password>
    </server>
  </servers>
  
  <profiles>
    <profile>
      <id>release</id>
      <properties>
        <gpg.keyname>YOUR_GPG_KEY_ID</gpg.keyname>
      </properties>
    </profile>
  </profiles>
</settings>
```

## Release Process

### 1. Update Version

```bash
# Remove -SNAPSHOT suffix
mvn versions:set -DnewVersion=0.1.0
mvn versions:commit
```

### 2. Build and Test

```bash
mvn clean verify
```

### 3. Deploy to Central

```bash
mvn clean deploy -Prelease
```

### 4. Tag Release

```bash
git add .
git commit -m "Release 0.1.0"
git tag v0.1.0
git push origin main --tags
```

### 5. Create GitHub Release

1. Go to https://github.com/Ksushik/jailbreak-detector/releases
2. Click "Create a new release"
3. Select tag `v0.1.0`
4. Upload CLI JAR: `jailbreak-detector-cli/target/jailbreak-detector-cli-0.1.0-all.jar`
5. Add release notes

### 6. Prepare Next Version

```bash
mvn versions:set -DnewVersion=0.2.0-SNAPSHOT
mvn versions:commit
git add .
git commit -m "Prepare for next development iteration"
git push origin main
```

## GitHub Actions Release (Recommended)

Create `.github/workflows/release.yml`:

```yaml
name: Release

on:
  push:
    tags:
      - 'v*'

jobs:
  release:
    runs-on: ubuntu-latest
    
    steps:
      - uses: actions/checkout@v4
      
      - name: Setup Java
        uses: actions/setup-java@v4
        with:
          distribution: 'temurin'
          java-version: '21'
          server-id: central
          server-username: MAVEN_USERNAME
          server-password: MAVEN_PASSWORD
          gpg-private-key: ${{ secrets.GPG_PRIVATE_KEY }}
          gpg-passphrase: MAVEN_GPG_PASSPHRASE
      
      - name: Build and Deploy
        env:
          MAVEN_USERNAME: ${{ secrets.OSSRH_USERNAME }}
          MAVEN_PASSWORD: ${{ secrets.OSSRH_TOKEN }}
          MAVEN_GPG_PASSPHRASE: ${{ secrets.GPG_PASSPHRASE }}
        run: |
          mvn -B clean deploy -Prelease
      
      - name: Create GitHub Release
        uses: softprops/action-gh-release@v1
        with:
          files: |
            jailbreak-detector-cli/target/jailbreak-detector-cli-*-all.jar
          generate_release_notes: true
```

## Required GitHub Secrets

- `OSSRH_USERNAME`: Sonatype username
- `OSSRH_TOKEN`: Sonatype token
- `GPG_PRIVATE_KEY`: GPG private key (export with `gpg --export-secret-keys -a KEY_ID`)
- `GPG_PASSPHRASE`: GPG key passphrase

## Verification

After release, verify:

1. **Maven Central**: https://central.sonatype.com/artifact/io.github.jailbreakdetector/jailbreak-detector-core
2. **GitHub Release**: https://github.com/Ksushik/jailbreak-detector/releases
3. **Action works**: Test in another repo
