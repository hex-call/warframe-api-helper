#include <iostream>

#include <aes.hpp>
#include <HttpRequest.hpp>
#include <json.hpp>
#include <Pattern.hpp>
#include <Process.hpp>
#include <ProcessHandle.hpp>
#include <string.hpp>

using namespace soup;

static const uint8_t key[16] = { 76, 69, 79, 45, 65, 76, 69, 67, 9, 69, 79, 45, 65, 76, 69, 67 };
static const uint8_t iv[16] = { 49, 50, 70, 71, 66, 51, 54, 45, 76, 69, 51, 45, 113, 61, 57, 0 };

[[nodiscard]] static std::string gruzzleAuthz(const ProcessHandle& mod)
{
	std::cout << "Gruzzling...";
	const auto nonce_pattern = Pattern("22 4E 6F 6E 63 65 22 3A"); // "Nonce":
	const auto id_pattern = Pattern("22 69 64 22 3A 22"); // "id":"
	for (const auto& ai : mod.getAllocations())
	{
		if (auto nonce_res = mod.externalScan(ai.range, nonce_pattern))
		{
			if (auto id_res = mod.externalScan(ai.range, id_pattern))
			{
				std::string nonce;
				nonce_res = nonce_res.add(8);
				for (char c; c = mod.externalRead<char>(nonce_res), c != ',' && c != '}'; nonce_res = nonce_res.add(1))
				{
					nonce.push_back(c);
				}

				std::string id;
				id_res = id_res.add(6);
				for (char c; c = mod.externalRead<char>(id_res), c != '"'; id_res = id_res.add(1))
				{
					id.push_back(c);
				}

				std::cout << " The crumbs have been gruzzled." << std::endl;
				return "?accountId=" + id + "&nonce=" + nonce;
			}
		}
	}
	std::cout << " Failed to gruzzle the crumbs." << std::endl;
	return {};
}

int main()
{
	auto proc = Process::get("Warframe.x64.exe");
#if !SOUP_WINDOWS
	if (!proc)
	{
		proc = Process::get("Warframe.x64.ex");
	}
#endif
	if (!proc)
	{
		std::cout << "Process not found." << std::endl;
#if SOUP_WINDOWS
		system("pause > nul");
#endif
		return 1;
	}
	auto mod = proc->open();
	SOUP_IF_UNLIKELY (!mod)
	{
		std::cout << "Failed to open process." << std::endl;
#if SOUP_WINDOWS
		system("pause > nul");
#endif
		return 2;
	}
	auto authz = gruzzleAuthz(*mod);
	SOUP_IF_UNLIKELY (authz.empty())
	{
#if SOUP_WINDOWS
		system("pause > nul");
#endif
		return 3;
	}
	std::cout << authz << std::endl;
	std::cout << "Downloading inventory... ";
	// Note: Could also use api.warframe.com
	HttpRequest hr("mobile.warframe.com", "/api/inventory.php" + authz);
	auto res = hr.execute();
	SOUP_IF_UNLIKELY (!res)
	{
		std::cout << "Request failed." << std::endl;
#if SOUP_WINDOWS
		system("pause > nul");
#endif
		return 5;
	}
	auto inventory = std::move(res->body);
	auto jr = json::decode(inventory);
	SOUP_IF_UNLIKELY (!jr)
	{
		std::cout << "Received an invalid response." << std::endl;
#if SOUP_WINDOWS
		system("pause > nul");
#endif
		return 6;
	}
	string::toFile("inventory.json", jr->encodePretty());
	aes::pkcs7Pad(inventory);
	aes::cbcEncrypt(
		reinterpret_cast<uint8_t*>(inventory.data()), inventory.size(),
		key, 16,
		iv
	);
	string::toFile("lastData.dat", inventory);
	std::cout << "Saved to inventory.json & lastData.dat in working directory." << std::endl;
#if SOUP_WINDOWS
	system("pause > nul");
#endif
	return 0;
}
