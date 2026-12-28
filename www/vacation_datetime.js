// Converts datetime-local inputs between UTC (server storage) and the browser's local timezone.
document.addEventListener('DOMContentLoaded', function() {
	document.querySelectorAll('input[type="datetime-local"][data-utc]').forEach(function(input) {
		let utc = input.getAttribute('data-utc');
		if (utc) {
			let d = new Date(utc);
			let pad = function(n) { return String(n).padStart(2, '0'); };
			input.value = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());
		}
	});
	document.querySelectorAll('form').forEach(function(form) {
		form.addEventListener('submit', function() {
			form.querySelectorAll('input[type="datetime-local"]').forEach(function(input) {
				if (input.value && input.name) {
					let utc = new Date(input.value).toISOString();
					let hidden = document.createElement('input');
					hidden.type = 'hidden';
					hidden.name = input.name;
					hidden.value = utc;
					input.parentNode.insertBefore(hidden, input);
					input.removeAttribute('name');
				}
			});
		});
	});
});
