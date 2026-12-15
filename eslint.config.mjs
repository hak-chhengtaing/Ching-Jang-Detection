import firebaseRulesPlugin from '@firebase/eslint-plugin-security-rules';

export default [
  {
    ignores: ['dist/**/*', 'node_modules/**/*', 'python_bot/**/*'],
  },
  firebaseRulesPlugin.configs['flat/recommended'],
];
