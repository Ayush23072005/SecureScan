import { render, screen, fireEvent } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import App from '../App';
import { neutralizeCsvCell } from '../services/api';

describe('SecureScan AI Frontend', () => {
  it('renders URL Scanner as primary view and supports navigation', () => {
    render(<App />);
    expect(screen.getByText('Lexical Phishing URL Scanner')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('https://example.com/account/login')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Batch Scanner' }));
    expect(screen.getByText('Batch CSV URL Scanner')).toBeInTheDocument();
  });

  it('preserves scanner URL input when navigating away and back', () => {
    render(<App />);
    const input = screen.getByLabelText('URL to analyze') as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'https://example.com/preserved' } });

    fireEvent.click(screen.getByRole('button', { name: 'Batch Scanner' }));
    fireEvent.click(screen.getByRole('button', { name: 'URL Scanner' }));

    expect((screen.getByLabelText('URL to analyze') as HTMLInputElement).value).toBe(
      'https://example.com/preserved',
    );
  });

  it('neutralizes CSV formula injection characters', () => {
    expect(neutralizeCsvCell('=HYPERLINK("http://evil.invalid")')).toBe(
      '"\'=HYPERLINK(""http://evil.invalid"")"',
    );
    expect(neutralizeCsvCell('+1+2')).toBe("'+1+2");
    expect(neutralizeCsvCell('https://example.com')).toBe('https://example.com');
  });
});
