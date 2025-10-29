using Scrypt;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace testando_scrypt
{
    class Program
    {
        static void Main(string[] args)
        {
            //SCRYPT

            // Cria uma instância do codificador scrypt
            var encoder = new ScryptEncoder();

            // Simulando uma senha digitada pelo usuário
            string senhaOriginal = "minhaSenhaSuperSegura123";

            // Gera o hash scrypt da senha
            string hashGerado = encoder.Encode(senhaOriginal);

            Console.WriteLine($"Hash gerado: {hashGerado}");

            // Agora vamos verificar se a senha está correta
            bool senhaCorreta = encoder.Compare("minhaSenhaSuperSegura123", hashGerado);
            bool senhaErrada = encoder.Compare("senhaErrada", hashGerado);

            Console.WriteLine($"Senha correta? {senhaCorreta}");
            Console.WriteLine($"Senha errada? {senhaErrada}");

            //BCRYPT

            // Senha original
            string senha = "minhaSenha123";

            // Gera o hash bcrypt (já com salt interno)
            string hash = BCrypt.Net.BCrypt.HashPassword(senha);

            Console.WriteLine($"Hash gerado: {hash}");

            // Verifica se a senha confere
            bool senhaCorretaB = BCrypt.Net.BCrypt.Verify("minhaSenha123", hash);
            bool senhaErradaB = BCrypt.Net.BCrypt.Verify("senhaErrada", hash);

            Console.WriteLine($"Senha correta? {senhaCorreta}");
            Console.WriteLine($"Senha errada? {senhaErrada}");

            //MD5

            string senhamd5 = "minhaSenha123";

            // 🔹 Gera um salt manualmente
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            string saltBase64 = Convert.ToBase64String(salt);

            // 🔹 Combina senha + salt
            string senhaComSalt = senhamd5 + saltBase64;

            // 🔹 Cria o hash MD5
            using var md5 = MD5.Create();
            byte[] hashBytes = md5.ComputeHash(Encoding.UTF8.GetBytes(senhaComSalt));
            string hashmd5 = Convert.ToBase64String(hashBytes);

            Console.WriteLine($"Hash (MD5): {hashmd5}");
            Console.WriteLine($"Salt: {saltBase64}");

            //SHA

            string senhasha = "minhaSenha123";

            // 🔹 Gera o salt manualmente
            byte[] saltsha = RandomNumberGenerator.GetBytes(16);
            string saltBase64sha = Convert.ToBase64String(saltsha);

            // 🔹 Combina senha + salt
            string senhaComSaltsha = senhasha + saltBase64sha;

            // 🔹 Cria o hash SHA256
            using var sha = SHA256.Create();
            byte[] hashBytessha = sha.ComputeHash(Encoding.UTF8.GetBytes(senhaComSaltsha));
            string hashsha = Convert.ToBase64String(hashBytessha);

            Console.WriteLine($"Hash (SHA256): {hashsha}");
            Console.WriteLine($"Salt: {saltBase64sha}");
        }
    }
}
