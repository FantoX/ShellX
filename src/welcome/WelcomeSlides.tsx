import { useEffect, useEffectEvent, useState } from 'react';
import { ArrowLeft, ArrowRight } from 'lucide-react';
import { APP_LOGO_PUBLIC_PATH } from '../branding';
import copyPicture from './copy.webp';
import filesPicture from './files.webp';
import healthPicture from './health.webp';
import securityPicture from './security.webp';

const slides = [
  {
    title: 'Welcome to ShellX',
    text: 'Your servers, their files and their health in one window. Work in a terminal with the files of the same server open beside it.',
    picture: filesPicture,
    alt: 'A terminal on a server with its files beside it and the saved sessions on the left'
  },
  {
    title: 'Copy between servers that can’t reach each other',
    text: 'Right-click a file and choose another server. If the two have no connection to each other, ShellX passes the file through your computer.',
    picture: copyPicture,
    alt: 'A database dump on its way from one server to another'
  },
  {
    title: 'See which server needs attention',
    text: 'Check CPU, memory and disk of all your connected servers in one place. You install nothing on them.',
    picture: healthPicture,
    alt: 'CPU, memory, disk and load of several servers'
  },
  {
    title: 'Find the weak spots of a server',
    text: 'A read-only scan lists open ports, risky SSH settings and missing updates, and tells you what to do about each one.',
    picture: securityPicture,
    alt: 'A scan that found a reachable database port and allowed root login'
  }
];

interface WelcomeSlidesProps {
  /** Before the first setup, the end of the tour leads to it. */
  firstStart: boolean;
  onClose: () => void;
}

export function WelcomeSlides({ firstStart, onClose }: WelcomeSlidesProps): JSX.Element {
  const [index, setIndex] = useState(0);
  const last = index === slides.length - 1;
  const next = (): void => (last ? onClose() : setIndex(index + 1));
  const back = (): void => setIndex(Math.max(0, index - 1));

  const onKeyDown = useEffectEvent((event: KeyboardEvent) => {
    if (event.key === 'Escape') {
      onClose();
    } else if (event.key === 'ArrowLeft') {
      back();
    } else if (event.key === 'ArrowRight' && !last) {
      next();
    } else {
      return;
    }
    event.preventDefault();
  });
  useEffect(() => {
    const listener = (event: KeyboardEvent): void => onKeyDown(event);
    window.addEventListener('keydown', listener);
    return () => window.removeEventListener('keydown', listener);
  }, []);

  return (
    <main className="welcome" role={firstStart ? undefined : 'dialog'} aria-label="ShellX tour">
      <section className="welcome-text" aria-live="polite">
        <img className="welcome-logo" src={APP_LOGO_PUBLIC_PATH} alt="" />
        <h1>{slides[index].title}</h1>
        <p>{slides[index].text}</p>
      </section>
      <div className="welcome-pictures">
        {slides.map((slide, at) => (
          <img
            key={slide.title}
            className={at === index ? 'is-shown' : ''}
            src={slide.picture}
            alt={slide.alt}
            aria-hidden={at !== index}
            width={1760}
            height={1100}
          />
        ))}
      </div>
      <footer className="welcome-bar">
        <button className="secondary-button" type="button" onClick={onClose}>
          {firstStart ? 'Skip to App' : 'Close Tour'}
        </button>
        <div className="welcome-dots">
          {slides.map((slide, at) => (
            <button
              key={slide.title}
              type="button"
              aria-label={`${at + 1} of ${slides.length}: ${slide.title}`}
              aria-current={at === index ? 'step' : undefined}
              onClick={() => setIndex(at)}
            />
          ))}
        </div>
        <div className="welcome-steps">
          <button className="secondary-button" type="button" disabled={index === 0} onClick={back}>
            <ArrowLeft size={15} aria-hidden="true" />
            Back
          </button>
          <button className="primary-button" type="button" autoFocus onClick={next}>
            {last ? (firstStart ? 'Set Up ShellX' : 'Done') : 'Next'}
            {!last && <ArrowRight size={15} aria-hidden="true" />}
          </button>
        </div>
      </footer>
    </main>
  );
}
