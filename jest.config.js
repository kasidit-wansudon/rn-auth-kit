module.exports = {
  preset: '@react-native/jest-preset',
  testMatch: ['<rootDir>/test/*.test.{ts,tsx}'],
  testTimeout: 20_000,
  // @noble/hashes ships ES modules only.
  transformIgnorePatterns: ['node_modules/(?!((jest-)?react-native[^/]*|@react-native(-community)?|@noble)/)'],
  transform: { '^.+\\.(js|ts|tsx)$': 'babel-jest' },
};
