const COLOURS = {
  safe:       { score: '#3B6D11', bar: '#639922', badge_bg: '#EAF3DE', badge_border: '#97C459' },
  suspicious: { score: '#854F0B', bar: '#EF9F27', badge_bg: '#FAEEDA', badge_border: '#FAC775' },
  danger:     { score: '#A32D2D', bar: '#E24B4A', badge_bg: '#FCEBEB', badge_border: '#F09595' },
  neutral:    { score: '#6B7280', bar: '#9CA3AF', badge_bg: '#F3F4F6', badge_border: '#D1D5DB' }
};

const ICONS = {
  safe: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><polyline points="9 12 11 14 15 10"></polyline>',
  suspicious: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line>',
  danger: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line>',
  neutral: '<circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line>'
};

document.addEventListener('DOMContentLoaded', () => {
  const urlDisplay = document.getElementById('url-display');
  const urlStatus = document.getElementById('url-status');
  
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs || tabs.length === 0) return;
    
    const url = tabs[0].url;
    urlDisplay.textContent = url;

    if (url.startsWith('chrome://') || url.startsWith('chrome-extension://')) {
      urlStatus.textContent = 'Status';
      renderEdgeCase('Cannot analyse browser pages');
      return;
    }

    chrome.runtime.sendMessage({ type: 'ANALYZE', url }, (result) => {
      if (chrome.runtime.lastError) {
        urlStatus.textContent = 'Error';
        renderEdgeCase('Analysis failed — try reloading');
        return;
      }
      urlStatus.textContent = 'Target';
      renderResult(result);
    });
  });

  const socAlertsBtn = document.getElementById('soc-alerts-btn');
  if (socAlertsBtn) {
    socAlertsBtn.addEventListener('click', () => {
      chrome.tabs.create({ url: 'http://localhost:8501' });
    });
  }
});

function renderEdgeCase(message) {
  const scoreNumber = document.getElementById('score-number');
  const riskBadge = document.getElementById('risk-badge');
  const badgeText = document.getElementById('badge-text');
  const badgeIcon = document.getElementById('badge-icon');
  const progressBar = document.getElementById('progress-bar');
  const flagsSection = document.getElementById('flags-section');

  const theme = COLOURS.neutral;
  
  scoreNumber.textContent = '--';
  scoreNumber.style.color = theme.score;
  
  riskBadge.style.backgroundColor = theme.badge_bg;
  riskBadge.style.borderColor = theme.badge_border;
  riskBadge.style.color = theme.score;
  
  badgeText.textContent = 'N/A';
  badgeIcon.innerHTML = ICONS.neutral;
  
  progressBar.style.width = '0%';
  progressBar.style.backgroundColor = theme.bar;
  
  flagsSection.innerHTML = `<div class="message-state">${message}</div>`;
}

function renderResult(result) {
  const scoreNumber = document.getElementById('score-number');
  const riskBadge = document.getElementById('risk-badge');
  const badgeText = document.getElementById('badge-text');
  const badgeIcon = document.getElementById('badge-icon');
  const progressBar = document.getElementById('progress-bar');
  const flagsSection = document.getElementById('flags-section');

  const theme = COLOURS[result.riskLevel];

  // Update Score
  scoreNumber.textContent = result.score;
  scoreNumber.style.color = theme.score;

  // Update Badge
  riskBadge.style.backgroundColor = theme.badge_bg;
  riskBadge.style.borderColor = theme.badge_border;
  riskBadge.style.color = theme.score;
  badgeText.textContent = result.riskLevel.charAt(0).toUpperCase() + result.riskLevel.slice(1);
  badgeIcon.innerHTML = ICONS[result.riskLevel];

  // Update Progress Bar
  setTimeout(() => {
    progressBar.style.width = `${result.score}%`;
  }, 50);
  progressBar.style.backgroundColor = theme.bar;

  // Render Flags
  if (result.flags.length === 0) {
    flagsSection.innerHTML = '<div class="no-threats">No threats detected</div>';
  } else {
    flagsSection.innerHTML = '';
    result.flags.forEach(flag => {
      const row = document.createElement('div');
      row.className = 'flag-row';
      
      let dotColor = '#9CA3AF'; // low/grey
      if (flag.severity === 'high') dotColor = '#E24B4A'; // red
      else if (flag.severity === 'medium') dotColor = '#BA7517'; // amber

      row.innerHTML = `
        <div class="flag-dot" style="background-color: ${dotColor}"></div>
        <div class="flag-content">
          <div class="flag-label">${flag.label}</div>
          <div class="flag-detail">${flag.detail}</div>
        </div>
        <div class="flag-points">+${flag.points}</div>
      `;
      flagsSection.appendChild(row);
    });
  }
}
