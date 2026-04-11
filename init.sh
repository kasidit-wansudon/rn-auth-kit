#!/bin/bash
# init.sh — Scaffold React Native project structure for rn-auth-kit
set -e
echo "Scaffolding rn-auth-kit..."
mkdir -p src/screens/auth
mkdir -p src/components
mkdir -p src/hooks
mkdir -p src/stores
mkdir -p src/services/api
mkdir -p src/utils
mkdir -p src/types
mkdir -p src/navigation
mkdir -p __tests__

cat > package.json << 'EOF'
{
  "name": "rn-auth-kit",
  "version": "0.1.0",
  "private": true,
  "scripts": {
    "android": "react-native run-android",
    "ios": "react-native run-ios",
    "start": "react-native start",
    "test": "jest",
    "lint": "eslint . --ext .ts,.tsx"
  },
  "dependencies": {
    "react": "18.2.0",
    "react-native": "0.74.0",
    "zustand": "^4.5.0",
    "@react-navigation/native": "^6.1.0",
    "@react-native-async-storage/async-storage": "^1.23.0",
    "react-native-keychain": "^8.2.0",
    "axios": "^1.6.0"
  },
  "devDependencies": {
    "@types/react": "^18.2.0",
    "@types/react-native": "^0.73.0",
    "typescript": "^5.3.0",
    "@typescript-eslint/eslint-plugin": "^6.0.0"
  }
}
EOF

cat > tsconfig.json << 'EOF'
{
  "compilerOptions": {
    "target": "ES2020",
    "lib": ["ES2020"],
    "jsx": "react-native",
    "strict": true,
    "moduleResolution": "node",
    "paths": { "@/*": ["./src/*"] }
  }
}
EOF

cat > .gitignore << 'EOF'
node_modules/
.env
android/app/build/
ios/build/
*.log
.expo/
EOF

echo "✅ rn-auth-kit scaffold complete!"
echo "Next: npm install && npx react-native run-ios"
