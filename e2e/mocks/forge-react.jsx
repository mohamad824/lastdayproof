// Local e2e stand-in for @forge/react: renders the REAL frontend
// (src/frontend/index.jsx) as semantic DOM so Playwright can drive it
// by role/label like a user. This is a test harness only — it is not
// Atlassian UI Kit and proves nothing about the live tenant.
import React from 'react';
import { createRoot } from 'react-dom/client';

const headingTag = { xlarge: 'h1', large: 'h1', medium: 'h2',
  small: 'h3', xsmall: 'h4' };
export const Heading = ({ size = 'medium', children }) => {
  const Tag = headingTag[size] || 'h2';
  return <Tag>{children}</Tag>;
};
export const Text = ({ children }) => <p>{children}</p>;
export const Code = ({ children }) => <code>{children}</code>;
export const Stack = ({ children }) => <div>{children}</div>;
export const Inline = ({ children }) => <div>{children}</div>;
export const Lozenge = ({ children }) => <span>{children}</span>;
export const Spinner = () => <span role="progressbar">Loading</span>;
export const Button = ({ children, onClick, isDisabled }) => (
  <button type="button" onClick={onClick} disabled={!!isDisabled}>
    {children}
  </button>
);
export const SectionMessage = ({ title, children }) => (
  <section aria-label={title}>
    {title ? <h2>{title}</h2> : null}
    {children}
  </section>
);
export const Textfield = ({ placeholder, value, onChange }) => (
  <input aria-label={placeholder} placeholder={placeholder}
    value={value ?? ''} onChange={onChange} />
);
export const TextArea = ({ placeholder, value, onChange }) => (
  <textarea aria-label={placeholder} placeholder={placeholder}
    value={value ?? ''} onChange={onChange} />
);

export default {
  render(element) {
    createRoot(document.getElementById('root')).render(element);
  },
};
