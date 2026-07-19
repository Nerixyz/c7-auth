export default {
	async fetch(request, env, _ctx): Promise<Response> {
		const url = new URL(request.url);

		if (url.pathname === "/oauth/token") {
			const fd = await request.formData();
			const grantType = fd.get("grant_type");
			if (grantType === "refresh_token") {
				return handleRefreshToken(fd, env);
			} else if (grantType === "authorization_code") {
				return handleAuthorizationCode(fd, env);
			} else {
				return makeBadRequest("Unexpected grant_type");
			}
		}

		return env.ASSETS.fetch(request);
	},
} satisfies ExportedHandler<Env>;

async function handleRefreshToken(fd: FormData, env: Env) {
	const refreshToken = fd.get("refresh_token");
	const clientID = fd.get("client_id");
	if (clientID !== env.CLIENT_ID) {
		return makeBadRequest("Bad client ID");
	}
	if (!refreshToken || typeof refreshToken !== "string") {
		return makeBadRequest("Missing 'refresh_token'");
	}

	return fetch("https://id.kick.com/oauth/token", {
		method: "POST",
		body: new URLSearchParams({
			refresh_token: refreshToken,
			client_id: env.CLIENT_ID,
			client_secret: env.CLIENT_SECRET,
			grant_type: "refresh_token",
		}),
	});
}

async function handleAuthorizationCode(fd: FormData, env: Env) {
	const code = fd.get("code");
	const redirectURI = fd.get("redirect_uri");
	const codeVerifier = fd.get("code_verifier");
	const clientID = fd.get("client_id");
	if (clientID !== env.CLIENT_ID) {
		return makeBadRequest("Bad client ID");
	}
	if (!code || typeof code !== "string") {
		return makeBadRequest("Missing 'code'");
	}
	if (!redirectURI || typeof redirectURI !== "string") {
		return makeBadRequest("Missing 'redirect_uri'");
	}
	if (!codeVerifier || typeof codeVerifier !== "string") {
		return makeBadRequest("Missing 'code_verifier'");
	}

	return fetch("https://id.kick.com/oauth/token", {
		method: "POST",
		body: new URLSearchParams({
			code,
			client_id: env.CLIENT_ID,
			client_secret: env.CLIENT_SECRET,
			redirect_uri: redirectURI,
			grant_type: "authorization_code",
			code_verifier: codeVerifier,
		}),
	});
}

function makeBadRequest(message: string) {
	return new Response(
		JSON.stringify({
			message,
		}),
		{
			headers: { "Content-Type": "application/json" },
			status: 400,
		},
	);
}
