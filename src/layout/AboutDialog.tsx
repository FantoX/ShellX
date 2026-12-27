import { useEffect, useState } from "react";
import { Download, ExternalLink, GitBranch, Mail, SquarePlay, X } from "lucide-react";
import { APP_NAME } from "../branding";
import type { AppRuntimeInfo } from "../host/types";
import { updateLabel, updateStatus, type UpdateState } from "../updates/updates";

const developerLogoPath = "./fantox-github-logo.png";
const githubUrl = "https://github.com/FantoX/";
const youtubeUrl = "https://www.youtube.com/@fantox001";
const bugReportEmail = "shubhapratimbiswas@gmail.com";
const bugReportMailto = `mailto:${bugReportEmail}`;

interface AboutDialogProps {
  update: UpdateState;
  onUpdate: () => void;
  onCheckForUpdates: () => void;
  onClose: () => void;
}

export function AboutDialog({
  update,
  onUpdate,
  onCheckForUpdates,
  onClose,
}: AboutDialogProps): JSX.Element {
  const [linkStatus, setLinkStatus] = useState("");
  const [appInfo, setAppInfo] = useState<AppRuntimeInfo | null>(null);

  useEffect(() => {
    const closeOnEscape = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        onClose();
      }
    };

    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [onClose]);

  useEffect(() => {
    if (!linkStatus) {
      return undefined;
    }

    const timer = window.setTimeout(() => setLinkStatus(""), 2600);
    return () => window.clearTimeout(timer);
  }, [linkStatus]);

  useEffect(() => {
    let mounted = true;

    void window.shellx.appInfo
      .get()
      .then((info) => {
        if (mounted) {
          setAppInfo(info);
        }
      })
      .catch(() => {
        if (mounted) {
          setAppInfo(null);
        }
      });

    return () => {
      mounted = false;
    };
  }, []);

  const openTrustedUrl = (url: string, label: string): void => {
    setLinkStatus(`Opening ${label}...`);

    void (async () => {
      try {
        const result = await window.shellx.shell.openTrustedExternalUrl(url);

        if (result.success) {
          setLinkStatus(`${label} opened successfully.`);
        } else {
          setLinkStatus(result.error ?? "Could not open the link.");
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : "An unexpected error occurred.";
        setLinkStatus(`${label}: ${msg}`);
      }
    })();
  };

  const runtimeDetails = appInfo
    ? [
        ["App", appInfo.appVersion],
        ["Build", `${appInfo.buildVersion} - ${appInfo.mode}`],
        ["Tauri", appInfo.tauriVersion],
        ["WebView", appInfo.webviewVersion],
        ["Platform", `${appInfo.platform} ${appInfo.arch}`],
      ]
    : [
        ["App", "Loading..."],
        ["Build", "Loading..."],
        ["Platform", "Loading..."],
      ];

  return (
    <div
      className="about-dialog-backdrop"
      role="presentation"
      onMouseDown={onClose}
    >
      <section
        className="about-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="about-dialog-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <button
          className="about-close"
          type="button"
          aria-label="Close About dialog"
          onClick={onClose}
        >
          <X size={16} />
        </button>

        <div className="about-hero">
          <img src={developerLogoPath} alt="FantoX GitHub logo" />
          <div>
            <p className="section-kicker">About {APP_NAME}</p>
            <h1 id="about-dialog-title">Built by Shubha Pratim Biswas</h1>
            <span>FantoX</span>
          </div>
        </div>

        <div className="about-copy">
          <p>
            {APP_NAME} is my part-time project that I built slowly day by day
            after my job hours. I am a backend developer and DevOps engineer
            focused on practical tools for server operations and reliable
            workflows.
          </p>
          <p>
            Thank you for using {APP_NAME}. Please report bugs, issues, or
            feedback by email so the project can be improved carefully and
            respectfully.
          </p>
          <p>
            © 2026 Shubha Pratim Biswas. Free to use, also at work, under the
            PolyForm Shield License 1.0.0. Reselling is not allowed.
          </p>
        </div>

        <div className="about-contact-card">
          <Mail size={16} />
          <div>
            <strong>Bug reports</strong>
            <span>Issues, feedback, and maintenance requests</span>
            <button
              type="button"
              onClick={() => openTrustedUrl(bugReportMailto, "Contact Email")}
            >
              {bugReportEmail}
            </button>
          </div>
        </div>

        <div className="about-update-card">
          <Download size={16} />
          <div role="status">
            <strong>Updates</strong>
            <span>{updateStatus(update)}</span>
          </div>
          <button
            className={update.found?.version ? "primary-small-button" : "secondary-button"}
            type="button"
            disabled={update.step !== "idle"}
            onClick={update.found?.version ? onUpdate : onCheckForUpdates}
          >
            {updateLabel(update) || "Check for Updates"}
          </button>
        </div>

        <div className="about-runtime-card" aria-label={`${APP_NAME} runtime information`}>
          {runtimeDetails.map(([label, value]) => (
            <span key={label}>
              <b>{label}</b>
              <strong>{value}</strong>
            </span>
          ))}
        </div>

        {linkStatus && <div className="about-link-status">{linkStatus}</div>}

        <div className="about-links" aria-label="Developer links">
          <button type="button" onClick={() => openTrustedUrl(githubUrl, "GitHub")}>
            <GitBranch size={15} />
            GitHub
            <ExternalLink size={13} />
          </button>
          <button type="button" onClick={() => openTrustedUrl(bugReportMailto, "Contact Email")}>
            <Mail size={15} />
            Contact Email
            <ExternalLink size={13} />
          </button>
          <button type="button" onClick={() => openTrustedUrl(youtubeUrl, "YouTube")}>
            <SquarePlay size={16} />
            YouTube
            <ExternalLink size={13} />
          </button>
        </div>
      </section>
    </div>
  );
}
