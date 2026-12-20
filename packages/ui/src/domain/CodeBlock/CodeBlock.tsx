'use client';

import { useEffect, useState, type ComponentProps } from 'react';
import { Button, IconButton } from '../../components/Button/Button';
import { Input } from '../../components/Input/Input';
import { Icon } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './CodeBlock.module.css';

/** The "copied" tick on a copy button: on, then off again after `ms`. */
function useCopied(ms = 1600): [boolean, () => void] {
  const [on, setOn] = useState(false);
  useEffect(() => {
    if (!on) return;
    const t = window.setTimeout(() => setOn(false), ms);
    return () => window.clearTimeout(t);
  }, [on, ms]);
  return [on, () => setOn(true)];
}

function writeClipboard(text: string) {
  void navigator.clipboard?.writeText(text);
}

export type CodeBlockProps = Omit<ComponentProps<'div'>, 'children'> & {
  /** The command or config to show and copy, as plain text. */
  children: string;
  /** Called after the text is put on the clipboard (show a toast such as "복사했어요"). */
  onCopy?: (text: string) => void;
  /** Accessible name of the copy button (default 복사). */
  copyLabel?: string;
};

/** A copyable block of code (a shell command, a config snippet) in a quiet well, with a copy button in its corner. */
export function CodeBlock({ children, onCopy, copyLabel = '복사', className, ...rest }: CodeBlockProps) {
  const [copied, flash] = useCopied();
  return (
    <div className={cx(s.code, className)} {...rest}>
      <pre className={s.codePre}>
        <code>{children}</code>
      </pre>
      <IconButton
        className={s.codeCopy}
        onClick={() => {
          writeClipboard(children);
          onCopy?.(children);
          flash();
        }}
        aria-label={copyLabel}
        data-copied={copied}
      >
        <Icon name={copied ? 'check' : 'copy'} size={14} />
      </IconButton>
    </div>
  );
}

export type CopyFieldProps = Omit<ComponentProps<'div'>, 'children'> & {
  /** The value to show (read-only) and copy: a link, a token, a URL. */
  value: string;
  /** Accessible name of the field. */
  label: string;
  /** Called after the value is put on the clipboard (show a toast such as "초대 링크를 복사했어요"). */
  onCopy?: (value: string) => void;
};

/** A read-only value with a copy button beside it (invite links, webhook URLs, tokens). */
export function CopyField({ value, label, onCopy, className, ...rest }: CopyFieldProps) {
  const [copied, flash] = useCopied();
  return (
    <div className={cx(s.copyRow, className)} {...rest}>
      <Input
        className={s.copyInput}
        value={value}
        readOnly
        aria-label={label}
        spellCheck={false}
        onFocus={(e) => e.currentTarget.select()}
      />
      <Button
        variant="outline"
        className={s.copyBtn}
        onClick={() => {
          writeClipboard(value);
          onCopy?.(value);
          flash();
        }}
      >
        <Icon name={copied ? 'check' : 'copy'} size={14} />
        {copied ? '복사됨' : '복사'}
      </Button>
    </div>
  );
}
