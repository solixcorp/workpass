/** CSS Modules: `import s from './Button.module.css'` gives a map of local → hashed class names. */
declare module '*.module.css' {
  const classes: { readonly [key: string]: string };
  export default classes;
}

declare module '*.css';
