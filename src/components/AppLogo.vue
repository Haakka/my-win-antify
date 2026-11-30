<template>
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 1024 1024"
    role="img"
    aria-label="MyWinAntify"
  >
    <defs>
      <linearGradient id="antify-logo-bg" x1="120" y1="68" x2="904" y2="956" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#38A5FF" />
        <stop offset="44%" stop-color="#0A7AFF" />
        <stop offset="100%" stop-color="#0044B2" />
      </linearGradient>
      <radialGradient id="antify-logo-glow" cx="25%" cy="18%" r="64%">
        <stop offset="0%" stop-color="#9EE6FF" stop-opacity="0.48" />
        <stop offset="52%" stop-color="#0A7AFF" stop-opacity="0" />
        <stop offset="100%" stop-color="#002366" stop-opacity="0.28" />
      </radialGradient>
      <linearGradient id="antify-logo-right" x1="500" y1="220" x2="770" y2="780" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#E0EFFF" />
        <stop offset="60%" stop-color="#C4E0FF" />
        <stop offset="100%" stop-color="#9BC8FF" />
      </linearGradient>
      <linearGradient id="antify-logo-left" x1="250" y1="774" x2="560" y2="210" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#ECF5FF" />
        <stop offset="45%" stop-color="#FFFFFF" />
        <stop offset="100%" stop-color="#FFFFFF" />
      </linearGradient>
      <linearGradient id="antify-logo-flow" x1="205" y1="650" x2="830" y2="480" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#22D3EE" />
        <stop offset="42%" stop-color="#7DD3FC" />
        <stop offset="76%" stop-color="#E0F7FF" />
        <stop offset="100%" stop-color="#FFFFFF" />
      </linearGradient>
    </defs>

    <rect x="24" y="24" width="976" height="976" rx="228" fill="url(#antify-logo-bg)" />
    <rect x="24" y="24" width="976" height="976" rx="228" fill="url(#antify-logo-glow)" />

    <path
      d="M 465 242 C 486 208 542 212 563 249 L 774 719 C 786 746 767 774 738 774 L 668 774 C 650 774 634 763 627 746 L 486 410 Z"
      fill="url(#antify-logo-right)"
    />
    <path
      d="M 286 774 C 257 774 238 746 250 719 L 461 249 C 482 206 542 206 563 249 L 589 307 C 555 325 531 356 512 404 L 397 746 C 390 763 374 774 356 774 Z"
      fill="url(#antify-logo-left)"
    />
    <path
      d="M 218 622 C 336 550 510 510 704 514 L 678 464 C 672 452 685 439 697 446 L 820 520 C 831 527 831 543 820 550 L 692 628 C 680 635 667 623 673 611 L 700 564 C 524 564 374 604 254 678 C 231 692 202 678 200 653 C 199 640 206 629 218 622 Z"
      fill="url(#antify-logo-flow)"
    />
  </svg>
</template>
