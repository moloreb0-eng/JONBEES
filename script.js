document.addEventListener('DOMContentLoaded', () => {
	const navbar = document.querySelector('.navbar-wrap');
	if (!navbar) {
		return;
	}

	let lastScrollY = window.scrollY;
	const threshold = 14;

	window.addEventListener('scroll', () => {
		const currentScrollY = window.scrollY;
		const isNearTop = currentScrollY <= 8;
		const isScrollingUp = currentScrollY < lastScrollY;
		const movedEnough = Math.abs(currentScrollY - lastScrollY) > threshold;

		if (isNearTop) {
			navbar.classList.remove('navbar-hidden');
		} else if (movedEnough) {
			if (isScrollingUp) {
				navbar.classList.remove('navbar-hidden');
			} else {
				navbar.classList.add('navbar-hidden');
			}
			lastScrollY = currentScrollY;
		} else {
			return;
		}

		lastScrollY = currentScrollY;
	}, { passive: true });
});
