// Chargé avant MathJax, qui lit cette configuration au démarrage. Fichier à
// part : la CSP de la console refuse les scripts écrits dans la page.
// `\boldsymbol` est chargé à la demande par l'extension « autoload ».
window.MathJax = {
  tex: {
    inlineMath: [['$', '$'], ['\\(', '\\)']],
    displayMath: [['$$', '$$'], ['\\[', '\\]']],
    tags: 'none',
  },
  options: { skipHtmlTags: ['script', 'noscript', 'style', 'textarea', 'pre'] },
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme)
  document.querySelector('.theme-toggle').textContent = theme === 'dark' ? 'Light' : 'Dark'
}

document.addEventListener('DOMContentLoaded', () => {
  applyTheme(localStorage.getItem('theme') || 'light')
  document.querySelector('.theme-toggle').addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'
    localStorage.setItem('theme', next)
    applyTheme(next)
  })

  const sections = document.querySelectorAll('.section')
  const links = document.querySelectorAll('.nav-links a')
  window.addEventListener('scroll', () => {
    let current = ''
    sections.forEach((section) => {
      if (window.scrollY >= section.offsetTop - 100) current = section.id
    })
    links.forEach((link) => link.classList.toggle('active', link.getAttribute('href') === `#${current}`))
  })
})
